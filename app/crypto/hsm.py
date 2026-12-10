"""PKCS#11 sessions on the SoftHSM token (D1).

The user PIN is read from a secret file, passed to C_Login once per process and
dropped. PKCS#11 login state belongs to the application, so one anchor session
keeps the token logged in and every component opens its own session on top of
it. Closing one component's session never logs out the others.

Every PKCS#11 call in the process goes through one lock. SoftHSM's file object
store returned CKR_GENERAL_ERROR when several sessions were used from different
threads at once; a single lock trades parallel HSM calls (each well under a
millisecond) for correctness.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pkcs11
from pkcs11.exceptions import PKCS11Error, UserAlreadyLoggedIn

from app.config import read_secret

DEFAULT_MODULE = "/usr/lib/softhsm/libsofthsm2.so"

# python-pkcs11's stubs type key objects without their mixins (wrap_key, sign,
# unwrap_key), so key handles are typed loosely at this one boundary.
KeyHandle = Any


class HsmError(Exception):
    """The token refused or could not complete an operation. Messages name the
    failing step and never include key material or a PIN."""


@dataclass(frozen=True, slots=True)
class HsmConfig:
    module_path: str = DEFAULT_MODULE
    token_label: str = "gateway"  # noqa: S105 (a token name, not a secret)
    user_pin_file: str = "/run/secrets/hsm_user_pin"
    # Prepended to every object label. Lets several deployments (or test stacks)
    # share one token without seeing each other's keys.
    label_prefix: str = ""

    @classmethod
    def from_env(cls) -> HsmConfig:
        return cls(
            module_path=os.environ.get("HSM_MODULE", DEFAULT_MODULE),
            token_label=os.environ.get("HSM_TOKEN_LABEL", "gateway"),
            user_pin_file=os.environ.get("HSM_USER_PIN_FILE", "/run/secrets/hsm_user_pin"),
            label_prefix=os.environ.get("HSM_LABEL_PREFIX", ""),
        )

    def label(self, name: str) -> str:
        return f"{self.label_prefix}{name}"


_state_lock = threading.Lock()
_call_lock = threading.RLock()
_libs: dict[str, Any] = {}
_anchors: dict[tuple[str, str], pkcs11.Session] = {}


def _token(config: HsmConfig) -> pkcs11.Token:
    lib = _libs.get(config.module_path)
    if lib is None:
        lib = pkcs11.lib(config.module_path)
        _libs[config.module_path] = lib
    return lib.get_token(token_label=config.token_label)


def _ensure_login(config: HsmConfig) -> None:
    key = (config.module_path, config.token_label)
    if key in _anchors:
        return
    token = _token(config)
    pin = read_secret(config.user_pin_file)
    try:
        anchor = token.open(user_pin=pin)
    except UserAlreadyLoggedIn:
        anchor = token.open()
    finally:
        del pin
    _anchors[key] = anchor


class HsmSession:
    def __init__(self, config: HsmConfig, *, login: bool = True) -> None:
        self.config = config
        self._lock = _call_lock
        self._closed = False
        try:
            with _state_lock:
                if login:
                    _ensure_login(config)
                token = _token(config)
            self._session = token.open(rw=login)
        except (PKCS11Error, OSError) as exc:
            # from None: a chained OSError could carry the PIN file path and a
            # library error could echo arguments; neither belongs in a log.
            raise HsmError(f"cannot open the HSM token ({type(exc).__name__})") from None

    def label(self, name: str) -> str:
        return self.config.label(name)

    @contextmanager
    def use(self) -> Iterator[pkcs11.Session]:
        with self._lock:
            if self._closed:
                raise HsmError("HSM session is closed")
            try:
                yield self._session
            except PKCS11Error as exc:
                raise HsmError(type(exc).__name__) from exc

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                self._session.close()
            except PKCS11Error:
                # The session is unusable either way; closing is best effort.
                pass


_HEX_RUN = re.compile(r"[0-9a-fA-F]+")


class PinLogFilter(logging.Filter):
    """Drops any log record whose message contains one of the PINs.

    Second line of defence behind "never log a PIN". It keeps SHA-256 digests,
    not the PINs, so the filter is not one more copy of the secret in memory.
    That only works for hex PINs, which is what the secret generator produces;
    any other PIN is rejected at construction rather than silently unfiltered.
    """

    def __init__(self, pins: Iterable[str]) -> None:
        super().__init__()
        self._digests: dict[int, set[bytes]] = {}
        for pin in pins:
            if not pin or _HEX_RUN.fullmatch(pin) is None:
                raise ValueError("PinLogFilter supports hex PINs only")
            digest = hashlib.sha256(pin.lower().encode()).digest()
            self._digests.setdefault(len(pin), set()).add(digest)

    @classmethod
    def from_files(cls, *paths: str | os.PathLike[str]) -> PinLogFilter:
        return cls(read_secret(Path(p)) for p in paths)

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except (TypeError, ValueError):
            message = str(record.msg)
        return not self.contains_pin(message)

    def contains_pin(self, text: str) -> bool:
        for run in _HEX_RUN.findall(text):
            lowered = run.lower().encode()
            for length, digests in self._digests.items():
                for start in range(len(lowered) - length + 1):
                    if hashlib.sha256(lowered[start : start + length]).digest() in digests:
                        return True
        return False
