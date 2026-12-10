"""Identity hooks the contract harness calls (C2).

scim() plays the tenant's provisioning client against the SCIM router. The
router is mounted on its own app around the stack's database, so these tests do
not depend on how app/main.py wires it.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.keycloak_admin import KeycloakSessionTerminator, LogoutError
from app.auth.scim import scim_router
from app.auth.scim_tokens import issue_token

if TYPE_CHECKING:
    from tests.contract.stack_impl import StackImpl


class _StackSessions:
    """Keycloak logout that honours stack.break_service("keycloak_logout")."""

    def __init__(self, stack: StackImpl) -> None:
        self._stack = stack

    def logout(self, subject: str) -> None:
        if "keycloak_logout" in self._stack.broken:
            raise LogoutError("ConnectError")
        KeycloakSessionTerminator(
            self._stack.realm.settings, self._stack.realm.admin_client_secret
        ).logout(subject)


@dataclass
class _Client:
    http: TestClient
    tokens: dict[str, str]


_clients: dict[str, _Client] = {}
_lock = threading.Lock()


def _client(stack: StackImpl) -> _Client:
    with _lock:
        client = _clients.get(stack.database)
        if client is None:
            app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
            app.include_router(scim_router(stack.engine("scim"), _StackSessions(stack)))
            client = _Client(TestClient(app), {})
            _clients[stack.database] = client
        return client


def _token(stack: StackImpl, client: _Client, tenant: str) -> str:
    with _lock:
        if tenant not in client.tokens:
            client.tokens[tenant] = issue_token(stack.owner, tenant)
        return client.tokens[tenant]


def scim(
    stack: StackImpl, method: str, path: str, body: dict[str, Any] | None, tenant: str
) -> tuple[int, dict[str, Any]]:
    client = _client(stack)
    token = _token(stack, client, tenant)
    is_user_create = method.upper() == "POST" and path.split("?")[0] == "/Users"
    if is_user_create and body is not None and "externalId" not in body:
        # A real provisioning client sends the IdP's id for the user. Keycloak is
        # the IdP here, so the user gets a Keycloak account and its subject, and
        # tokens Keycloak later issues for that user map to this SCIM row.
        subject = stack.realm.ensure_user(str(body["userName"]), tenant)
        body = {**body, "externalId": subject}
    resp = client.http.request(
        method,
        f"/scim/v2{path}",
        json=body,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/scim+json"},
    )
    data: dict[str, Any] = resp.json() if resp.content else {}
    if is_user_create and resp.status_code == 201:
        _register_user(stack, data, tenant)
    return resp.status_code, data


def _register_user(stack: StackImpl, created: dict[str, Any], tenant: str) -> None:
    """Tell the stack the user exists so worker.ask() reuses the SCIM row instead
    of inserting a second one with the same userName."""
    from tests.contract.stack_impl import _UserRow

    with stack._lock:
        stack.users.setdefault(
            created["userName"],
            _UserRow(uuid.UUID(created["id"]), created["externalId"], tenant),
        )
