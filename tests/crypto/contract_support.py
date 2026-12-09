"""Crypto hooks the contract harness calls (D1)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from app.contracts.keys import KeyProvider
from tests.crypto.ephemeral import EphemeralKeyProvider

if TYPE_CHECKING:
    from tests.contract.stack_impl import StackImpl


def make_key_provider() -> KeyProvider:
    return EphemeralKeyProvider()


def rotate_keys(stack: StackImpl) -> None:
    raise NotImplementedError("key rotation lands with the crypto work")


def restart_gateway(stack: StackImpl) -> None:
    raise NotImplementedError("restart lands with the crypto work")


def find_plaintext(stack: StackImpl, text: str) -> dict[str, int]:
    raise NotImplementedError("plaintext scan lands with the crypto work")


def hsm_pins(stack: StackImpl) -> tuple[str, str]:
    raise NotImplementedError("SoftHSM lands with the crypto work")


def kek_versions_in_use(stack: StackImpl) -> set[int]:
    raise NotImplementedError("key versions land with the crypto work")
