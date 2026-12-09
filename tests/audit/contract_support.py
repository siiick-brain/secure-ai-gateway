"""Audit hooks the contract harness calls (C5)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.audit.signing import Signer

if TYPE_CHECKING:
    from tests.contract.harness import TamperAction
    from tests.contract.stack_impl import StackImpl


class SoftwareSigner:
    """Process-local Ed25519 key, used until the HSM signer is wired in."""

    key_id = "test-ed25519"

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.generate()

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)


def make_signer() -> Signer:
    return SoftwareSigner()


def append_concurrently(
    stack: StackImpl, tenant: str, appenders: int, entries_each: int, roll_back_one: bool
) -> None:
    raise NotImplementedError("concurrent append harness lands with the audit work")


def checkpoint(stack: StackImpl, tenant: str) -> None:
    raise NotImplementedError("checkpointer lands with the audit work")


def tamper(stack: StackImpl, tenant: str, action: TamperAction) -> None:
    raise NotImplementedError("tamper harness lands with the audit work")


def verify(stack: StackImpl, tenant: str) -> list[str]:
    raise NotImplementedError("verification CLI lands with the audit work")
