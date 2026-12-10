"""The gateway-admin service account can end a user's Keycloak sessions.

The C1 and C2 tests accept a failed logout, because a revocation already
committed in the database is what blocks the user. That let a logout that
always failed go unnoticed, so this test checks that the real call succeeds.
"""

from __future__ import annotations

import httpx
import pytest

from app.auth.keycloak_admin import KeycloakSessionTerminator
from app.config import KeycloakSettings
from tests.contract.keycloak import KeycloakTestRealm

pytestmark = pytest.mark.integration


def test_service_account_logout_ends_the_users_sessions() -> None:
    realm = KeycloakTestRealm(KeycloakSettings())
    subject = realm.ensure_user("logout-probe", "t1")
    realm.token("logout-probe")  # a password grant opens a session

    sessions_url = (
        f"{realm.settings.base_url}/admin/realms/{realm.settings.realm}/users/{subject}/sessions"
    )
    headers = realm._admin_headers()
    assert httpx.get(sessions_url, headers=headers).json() != []

    KeycloakSessionTerminator(realm.settings, realm.admin_client_secret).logout(subject)

    assert httpx.get(sessions_url, headers=headers).json() == []
