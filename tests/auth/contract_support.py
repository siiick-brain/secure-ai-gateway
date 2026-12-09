"""Identity hooks the contract harness calls (C2)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from tests.contract.stack_impl import StackImpl


def scim(
    stack: StackImpl, method: str, path: str, body: dict[str, Any] | None, tenant: str
) -> tuple[int, dict[str, Any]]:
    raise NotImplementedError("SCIM lands with the identity work")
