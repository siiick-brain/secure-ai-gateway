"""SoftHSM-backed KeyProvider (D1).

KEKs are AES-256 token objects labelled kek-v<n>, sensitive and non-extractable,
usable only for AES key wrap (RFC 3394). A data key enters the token as a session
object for the length of one wrap call and leaves it the same way on unwrap; the
KEK itself never does.

Audit digest keys are per-tenant generic secrets; the HMAC runs inside the token.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass
from pkcs11 import Session as P11Session
from pkcs11.exceptions import MultipleObjectsReturned, NoSuchKey, PKCS11Error
from sqlalchemy import Engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.contracts.keys import KeyProviderError, WrappedKey
from app.crypto.hsm import HsmError, HsmSession, KeyHandle
from app.db.models import KeyVersion

KEK_BITS = 256
DIGEST_KEY_BITS = 256
_DEK_LENGTHS = frozenset({16, 24, 32})
_KEK_LABEL = re.compile(r"kek-v([1-9][0-9]*)")

# Applied to every long-lived secret. MODIFIABLE false stops a later
# C_SetAttributeValue from turning EXTRACTABLE back on.
_LOCKED_DOWN = {
    Attribute.TOKEN: True,
    Attribute.PRIVATE: True,
    Attribute.SENSITIVE: True,
    Attribute.EXTRACTABLE: False,
    Attribute.MODIFIABLE: False,
}
# A data key inside the token: session-only, gone when the session closes even
# if the explicit destroy below never runs.
_TRANSIENT_DEK = {
    Attribute.TOKEN: False,
    Attribute.PRIVATE: True,
    Attribute.SENSITIVE: False,
    Attribute.EXTRACTABLE: True,
}


def kek_label(version: int) -> str:
    return f"kek-v{version}"


class DbActiveVersion:
    """Reads the active KEK version from key_registry on every call.

    Every gateway process asks the database instead of caching, so a rotation in
    one process is seen by the next wrap in all of them. The cost is one indexed
    query per document written.
    """

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    def __call__(self) -> int:
        try:
            with Session(self._engine) as session:
                version = session.execute(
                    select(KeyVersion.version).where(KeyVersion.status == "active")
                ).scalar_one_or_none()
        except SQLAlchemyError as exc:
            raise KeyProviderError("key registry unavailable") from exc
        if version is None:
            raise KeyProviderError("no active key version")
        return version


class HsmKeyProvider:
    def __init__(self, hsm: HsmSession, active_version: Callable[[], int] | None = None) -> None:
        """With active_version, the registry decides which KEK wraps new keys.
        Without it (single process, first start) the provider decides from the
        token and the rotation code tells it about changes through activate()."""
        self._hsm = hsm
        self._source = active_version
        self._active: int | None = None

    @property
    def label_prefix(self) -> str:
        return self._hsm.config.label_prefix

    def close(self) -> None:
        self._hsm.close()

    # -- KeyProvider ---------------------------------------------------------

    def active_version(self) -> int:
        if self._source is not None:
            return self._source()
        if self._active is None:
            self._active = self._bootstrap()
        return self._active

    def wrap(self, dek: bytes) -> WrappedKey:
        return self.wrap_with(self.active_version(), dek)

    def wrap_with(self, version: int, dek: bytes) -> WrappedKey:
        if len(dek) not in _DEK_LENGTHS:
            raise KeyProviderError("data key has an invalid length")
        try:
            with self._hsm.use() as session:
                kek = self._kek(session, version)
                tmp = session.create_object(
                    {
                        Attribute.CLASS: ObjectClass.SECRET_KEY,
                        Attribute.KEY_TYPE: KeyType.AES,
                        Attribute.VALUE: dek,
                        **_TRANSIENT_DEK,
                    }
                )
                try:
                    blob = kek.wrap_key(tmp, mechanism=Mechanism.AES_KEY_WRAP)
                finally:
                    tmp.destroy()
        except HsmError as exc:
            raise KeyProviderError(f"wrap failed: {exc}") from None
        return WrappedKey(version, blob)

    def unwrap(self, wrapped: WrappedKey) -> bytes:
        try:
            with self._hsm.use() as session:
                kek = self._kek(session, wrapped.kek_version)
                tmp = kek.unwrap_key(
                    ObjectClass.SECRET_KEY,
                    KeyType.AES,
                    wrapped.blob,
                    mechanism=Mechanism.AES_KEY_WRAP,
                    template=_TRANSIENT_DEK,
                )
                try:
                    dek: bytes = tmp[Attribute.VALUE]
                finally:
                    tmp.destroy()
        except HsmError as exc:
            raise KeyProviderError(f"unwrap failed: {exc}") from None
        return dek

    def create_version(self) -> int:
        version = self.active_version() + 1
        self.ensure_version(version)
        return version

    def retire_version(self, version: int) -> None:
        """Destroys the KEK. Callers check first that no document references it;
        after this, any data key still wrapped by it is unrecoverable."""
        if version == self.active_version():
            raise KeyProviderError("refusing to destroy the active key version")
        try:
            with self._hsm.use() as session:
                for obj in session.get_objects(
                    {
                        Attribute.CLASS: ObjectClass.SECRET_KEY,
                        Attribute.LABEL: self._hsm.label(kek_label(version)),
                    }
                ):
                    obj.destroy()
        except HsmError as exc:
            raise KeyProviderError(f"retire failed: {exc}") from None

    def audit_digest(self, tenant: str, data: bytes) -> str:
        try:
            with self._hsm.use() as session:
                key = self._digest_key(session, tenant)
                mac: bytes = key.sign(data, mechanism=Mechanism.SHA256_HMAC)
        except HsmError as exc:
            raise KeyProviderError(f"audit digest failed: {exc}") from None
        return mac.hex()

    # -- rotation support ----------------------------------------------------

    def activate(self, version: int) -> None:
        if self._source is None:
            self._active = version

    def ensure_version(self, version: int) -> None:
        """Create kek-v<version> unless the token already holds it. Reusing an
        existing object is what makes an interrupted rotation resumable."""
        try:
            # The session lock makes find-then-create atomic for this process.
            with self._hsm.use() as session:
                label = self._hsm.label(kek_label(version))
                if self._find_secret(session, KeyType.AES, label) is None:
                    session.generate_key(
                        KeyType.AES,
                        KEK_BITS,
                        label=label,
                        id=version.to_bytes(4, "big"),
                        store=True,
                        template={
                            **_LOCKED_DOWN,
                            Attribute.WRAP: True,
                            Attribute.UNWRAP: True,
                            Attribute.ENCRYPT: False,
                            Attribute.DECRYPT: False,
                            Attribute.SIGN: False,
                            Attribute.VERIFY: False,
                            Attribute.DERIVE: False,
                        },
                    )
        except HsmError as exc:
            raise KeyProviderError(f"key creation failed: {exc}") from None

    def token_versions(self) -> list[int]:
        prefix = self.label_prefix
        versions: set[int] = set()
        try:
            with self._hsm.use() as session:
                for obj in session.get_objects(
                    {Attribute.CLASS: ObjectClass.SECRET_KEY, Attribute.KEY_TYPE: KeyType.AES}
                ):
                    label: str = obj[Attribute.LABEL]
                    if not label.startswith(prefix):
                        continue
                    match = _KEK_LABEL.fullmatch(label[len(prefix) :])
                    if match:
                        versions.add(int(match.group(1)))
        except HsmError as exc:
            raise KeyProviderError(f"listing key versions failed: {exc}") from None
        return sorted(versions)

    def ensure_tenant(self, tenant: str) -> None:
        """Create the tenant's digest key ahead of first use. Provisioning calls
        this so that two gateway processes never race to create it."""
        self.audit_digest(tenant, b"")

    # -- internals -----------------------------------------------------------

    def _bootstrap(self) -> int:
        versions = self.token_versions()
        if not versions:
            self.ensure_version(1)
            return 1
        if len(versions) == 1:
            return versions[0]
        # Guessing here could wrap new data keys with a retiring KEK.
        raise KeyProviderError("several key versions in the token; the registry must decide")

    def _kek(self, session: P11Session, version: int) -> KeyHandle:
        found = self._find_secret(session, KeyType.AES, self._hsm.label(kek_label(version)))
        if found is None:
            raise KeyProviderError("unknown key version")
        return found

    def _digest_key(self, session: P11Session, tenant: str) -> KeyHandle:
        if not tenant or "\x00" in tenant:
            raise KeyProviderError("invalid tenant")
        label = self._hsm.label(f"audit-digest-{tenant}")
        found = self._find_secret(session, KeyType.GENERIC_SECRET, label)
        if found is not None:
            return found
        # Two processes creating the same tenant key at once would each keep a
        # different key. ensure_tenant() at provisioning avoids that; the
        # session lock held by the caller covers threads of one process.
        key: KeyHandle = session.generate_key(
            KeyType.GENERIC_SECRET,
            DIGEST_KEY_BITS,
            label=label,
            store=True,
            template={
                **_LOCKED_DOWN,
                Attribute.SIGN: True,
                Attribute.VERIFY: True,
                Attribute.ENCRYPT: False,
                Attribute.DECRYPT: False,
                Attribute.WRAP: False,
                Attribute.UNWRAP: False,
                Attribute.DERIVE: False,
            },
        )
        return key

    @staticmethod
    def _find_secret(session: P11Session, key_type: KeyType, label: str) -> KeyHandle | None:
        try:
            key: KeyHandle = session.get_key(
                object_class=ObjectClass.SECRET_KEY, key_type=key_type, label=label
            )
        except NoSuchKey:
            return None
        except MultipleObjectsReturned:
            # Two objects under one label may hold different keys. Picking one
            # could make data unreadable later, so stop instead.
            raise KeyProviderError("duplicate key objects in the token") from None
        except PKCS11Error as exc:
            raise HsmError(type(exc).__name__) from exc
        return key
