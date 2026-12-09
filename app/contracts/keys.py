"""KeyProvider contract (D1).

Key encryption keys stay inside the HSM token. The gateway only ever holds a
plaintext data key for the duration of one encrypt or decrypt call.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class WrappedKey:
    kek_version: int
    blob: bytes


class KeyProviderError(Exception):
    """The HSM refused or could not complete the operation. Callers fail closed and
    the message never includes key material or the PIN."""


class KeyProvider(Protocol):
    def active_version(self) -> int: ...

    def wrap(self, dek: bytes) -> WrappedKey:
        """Wrap with the active KEK."""
        ...

    def unwrap(self, wrapped: WrappedKey) -> bytes:
        """Unwrap with the KEK named by wrapped.kek_version, active or retiring."""
        ...

    def create_version(self) -> int:
        """Create the next KEK in the token. Idempotent: if a KEK with the next
        label already exists from an interrupted attempt, it is reused."""
        ...

    def retire_version(self, version: int) -> None: ...

    def audit_digest(self, tenant: str, data: bytes) -> str:
        """Hex HMAC-SHA256 under the tenant's audit digest key (C5)."""
        ...
