from __future__ import annotations

from typing import Protocol


class SigningError(Exception):
    pass


class Signer(Protocol):
    """Signs canonical audit bytes with Ed25519. Implementations keep the private
    key in the HSM; nothing outside the signer ever holds it."""

    key_id: str

    def sign(self, data: bytes) -> bytes: ...
