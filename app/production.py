"""Zero-argument factories for the production gateway.

GATEWAY_KEY_PROVIDER and GATEWAY_AUDIT_SIGNER name the first two; app.main calls
the rest directly. Each one either returns a working component or raises
ProductionConfigError, so a misconfigured container exits at startup instead of
serving requests with a component that fails every call.
"""

import logging
import os
from functools import cache

from sqlalchemy import Engine, create_engine

from app.agent.fake_model import FakeChatModel
from app.agent.ollama_model import OllamaChatModel
from app.audit.hsm_signer import AUDIT_SIGNING, HsmEd25519Signer
from app.auth.keycloak_admin import KeycloakSessionTerminator
from app.config import KeycloakSettings, database_url, read_secret
from app.contracts.guard import ChatModel, InjectionClassifier
from app.contracts.keys import KeyProviderError
from app.crypto.hsm import HsmConfig, HsmError, HsmSession, PinLogFilter
from app.crypto.hsm_provider import DbActiveVersion, HsmKeyProvider
from app.crypto.rotation import KeyRotator, RotationError
from app.guards.model_classifier import ModelInjectionClassifier


class ProductionConfigError(RuntimeError):
    """A required production dependency is missing. The process must not start."""


@cache
def engine() -> Engine:
    # One pool per process. Factories run once per worker, so each worker shares
    # this engine between the key provider, the audit sink and the request path.
    return create_engine(database_url(), pool_pre_ping=True)


def key_provider() -> HsmKeyProvider:
    """HSM-held KEKs with the active version read from the key registry.

    initialize() makes sure an active version exists on first start; reconcile()
    picks up a KEK that a crashed rotation created in the token but never
    registered. Both take the registry lock, so several workers starting at once
    do not race.
    """
    try:
        keys = HsmKeyProvider(HsmSession(HsmConfig.from_env()), DbActiveVersion(engine()))
        rotator = KeyRotator(engine(), keys)
        rotator.initialize()
        rotator.reconcile()
    except (HsmError, KeyProviderError, RotationError, OSError) as exc:
        raise ProductionConfigError(f"key provider unavailable: {type(exc).__name__}") from exc
    return keys


def audit_signer() -> HsmEd25519Signer:
    try:
        return HsmEd25519Signer(HsmSession(HsmConfig.from_env()), AUDIT_SIGNING)
    except (HsmError, OSError) as exc:
        raise ProductionConfigError(f"audit signer unavailable: {type(exc).__name__}") from exc


def chat_model() -> ChatModel:
    """MODEL_BACKEND=ollama selects the local model server; anything else is
    refused except the explicit value fake, which makes no outbound calls."""
    backend = os.environ.get("MODEL_BACKEND", "fake")
    if backend == "ollama":
        if not os.environ.get("OLLAMA_MODEL"):
            raise ProductionConfigError("MODEL_BACKEND=ollama needs OLLAMA_MODEL")
        return OllamaChatModel.from_env()
    if backend == "fake":
        return FakeChatModel()
    raise ProductionConfigError("MODEL_BACKEND must be ollama or fake")


def injection_classifier() -> InjectionClassifier:
    """The trained classifier, pinned by digest.

    Both variables are required. The loader already fails closed on a bad
    artifact by scoring everything as an injection, but a gateway that refuses
    every question looks like an outage, so a bad artifact stops startup instead.
    """
    path = os.environ.get("INJECTION_CLASSIFIER_PATH")
    pin = os.environ.get("INJECTION_CLASSIFIER_SHA256")
    if not path or not pin:
        raise ProductionConfigError(
            "INJECTION_CLASSIFIER_PATH and INJECTION_CLASSIFIER_SHA256 are required"
        )
    classifier = ModelInjectionClassifier(path, expected_sha256=pin)
    if not classifier.ready:
        raise ProductionConfigError(f"injection classifier rejected: {classifier.load_error}")
    return classifier


def session_terminator() -> KeycloakSessionTerminator:
    """Keycloak logout through the gateway-admin service account.

    The secret is read on each call, so a rotated secret file takes effect
    without a restart. A missing file makes the logout fail, and the logout
    queue retries it; the revocation it backs is already committed by then.
    """
    path = os.environ.get(
        "KEYCLOAK_ADMIN_CLIENT_SECRET_FILE", "/run/secrets/keycloak_admin_client_secret"
    )
    return KeycloakSessionTerminator(KeycloakSettings.from_env(), lambda: read_secret(path))


def install_pin_filter() -> None:
    """Drop log records that contain an HSM PIN.

    Attached to handlers, not loggers: logger-level filters do not apply to
    records that propagate up from child loggers. Uvicorn's loggers keep their
    own handlers and do not propagate, so they are covered separately.
    """
    pin_files = [
        os.environ.get("HSM_USER_PIN_FILE", "/run/secrets/hsm_user_pin"),
        os.environ.get("HSM_SO_PIN_FILE", "/run/secrets/hsm_so_pin"),
    ]
    present = [p for p in pin_files if os.path.exists(p)]
    if not present:
        return
    pin_filter = PinLogFilter.from_files(*present)
    root = logging.getLogger()
    if not root.handlers:
        logging.basicConfig(level=logging.INFO)
    for name in ("", "uvicorn", "uvicorn.error", "uvicorn.access"):
        for handler in logging.getLogger(name).handlers:
            handler.addFilter(pin_filter)
