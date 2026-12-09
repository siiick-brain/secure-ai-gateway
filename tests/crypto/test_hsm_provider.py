"""SoftHSM KeyProvider against a real token (needs softhsm2, so integration)."""

from __future__ import annotations

import os
import secrets

import pytest
from pkcs11 import Attribute, KeyType, ObjectClass
from pkcs11.exceptions import AttributeSensitive

from app.contracts.keys import KeyProviderError, WrappedKey
from app.crypto.hsm import HsmSession
from app.crypto.hsm_provider import HsmKeyProvider, kek_label
from tests.crypto import hsm_session

pytestmark = pytest.mark.integration


@pytest.fixture
def provider() -> HsmKeyProvider:
    return HsmKeyProvider(HsmSession(hsm_session.config(f"unit-{secrets.token_hex(4)}/")))


def test_wrap_unwrap_round_trip(provider: HsmKeyProvider) -> None:
    dek = os.urandom(32)
    wrapped = provider.wrap(dek)
    assert wrapped.kek_version == 1
    assert dek not in wrapped.blob
    assert provider.unwrap(wrapped) == dek


def test_kek_never_leaves_the_token(provider: HsmKeyProvider) -> None:
    provider.wrap(os.urandom(32))
    hsm = HsmSession(hsm_session.config(provider.label_prefix))
    with hsm.use() as session:
        kek = session.get_key(
            object_class=ObjectClass.SECRET_KEY,
            key_type=KeyType.AES,
            label=hsm.label(kek_label(1)),
        )
        assert kek[Attribute.EXTRACTABLE] is False
        assert kek[Attribute.SENSITIVE] is True
        with pytest.raises(AttributeSensitive):
            kek[Attribute.VALUE]


def test_unknown_version_and_tampered_blob_fail_closed(provider: HsmKeyProvider) -> None:
    wrapped = provider.wrap(os.urandom(32))
    with pytest.raises(KeyProviderError):
        provider.unwrap(WrappedKey(7, wrapped.blob))
    bad = bytes([wrapped.blob[0] ^ 1]) + wrapped.blob[1:]
    with pytest.raises(KeyProviderError):
        provider.unwrap(WrappedKey(1, bad))
    with pytest.raises(KeyProviderError):
        provider.wrap(b"short")


def test_create_version_is_idempotent_and_retire_spares_the_active(
    provider: HsmKeyProvider,
) -> None:
    provider.active_version()
    provider.ensure_version(2)
    provider.ensure_version(2)
    assert provider.token_versions() == [1, 2]
    assert provider.create_version() == 2
    provider.activate(2)
    with pytest.raises(KeyProviderError):
        provider.retire_version(2)
    provider.retire_version(1)
    assert provider.token_versions() == [2]


def test_audit_digest_is_per_tenant(provider: HsmKeyProvider) -> None:
    a = provider.audit_digest("t1", b"synthetic question")
    assert len(a) == 64
    assert a == provider.audit_digest("t1", b"synthetic question")
    assert a != provider.audit_digest("t2", b"synthetic question")


def test_closed_session_fails_closed(provider: HsmKeyProvider) -> None:
    wrapped = provider.wrap(os.urandom(32))
    provider.close()
    with pytest.raises(KeyProviderError):
        provider.unwrap(wrapped)
