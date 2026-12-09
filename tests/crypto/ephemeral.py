"""In-memory KeyProvider for the integration suite until the SoftHSM provider is
wired into the harness. Keys live only in this process and die with it."""

from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap

from app.contracts.keys import KeyProviderError, WrappedKey


class EphemeralKeyProvider:
    def __init__(self) -> None:
        self._keks = {1: os.urandom(32)}
        self._active = 1
        self._digest_keys: dict[str, bytes] = {}

    def active_version(self) -> int:
        return self._active

    def wrap(self, dek: bytes) -> WrappedKey:
        return WrappedKey(self._active, aes_key_wrap(self._keks[self._active], dek))

    def unwrap(self, wrapped: WrappedKey) -> bytes:
        kek = self._keks.get(wrapped.kek_version)
        if kek is None:
            raise KeyProviderError("unknown key version")
        try:
            return aes_key_unwrap(kek, wrapped.blob)
        except InvalidUnwrap as exc:
            raise KeyProviderError("unwrap failed") from exc

    def create_version(self) -> int:
        version = max(self._keks) + 1
        self._keks[version] = os.urandom(32)
        return version

    def retire_version(self, version: int) -> None:
        self._keks.pop(version, None)

    def audit_digest(self, tenant: str, data: bytes) -> str:
        key = self._digest_keys.setdefault(tenant, os.urandom(32))
        return hmac.new(key, data, hashlib.sha256).hexdigest()
