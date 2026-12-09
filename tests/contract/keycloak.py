"""Keycloak admin helper for the integration suite.

Test users get a random password per test session. Nothing here is a stored
credential: the admin password is generated per checkout into secrets/.
"""

from __future__ import annotations

import secrets
import threading
import time

import httpx

from app.config import KeycloakSettings, read_secret

ADMIN_LOGIN_FILE = "/run/secrets/keycloak_admin_password"
TEST_CLIENT_ID = "gateway-cli"


class KeycloakTestRealm:
    def __init__(self, settings: KeycloakSettings) -> None:
        self.settings = settings
        self._passwords: dict[str, str] = {}
        self._subjects: dict[str, str] = {}
        self._tokens: dict[str, tuple[float, str]] = {}
        self._lock = threading.Lock()
        self._http = httpx.Client(timeout=10.0)
        # Several test sessions can share one Keycloak. A per-session suffix keeps
        # one session's password resets from invalidating another's users.
        self._suffix = secrets.token_hex(4)

    def username(self, name: str) -> str:
        return f"{name}-{self._suffix}"

    def _admin_headers(self) -> dict[str, str]:
        resp = self._http.post(
            f"{self.settings.base_url}/realms/master/protocol/openid-connect/token",
            data={
                "grant_type": "password",
                "client_id": "admin-cli",
                "username": "admin",
                "password": read_secret(ADMIN_LOGIN_FILE),
            },
        )
        resp.raise_for_status()
        return {"Authorization": f"Bearer {resp.json()['access_token']}"}

    def _admin(self, path: str) -> str:
        return f"{self.settings.base_url}/admin/realms/{self.settings.realm}{path}"

    def ensure_user(self, username: str, tenant: str) -> str:
        """Create the user if needed, set a fresh random password once per
        session and return the Keycloak subject."""
        with self._lock:
            if username in self._subjects:
                return self._subjects[username]
            headers = self._admin_headers()
            login = self.username(username)
            query = {"username": login, "exact": "true"}
            found = self._http.get(self._admin("/users"), params=query, headers=headers).json()
            if not found:
                self._http.post(
                    self._admin("/users"),
                    headers=headers,
                    json={
                        "username": login,
                        "enabled": True,
                        "firstName": username.title(),
                        "lastName": "Synthetic",
                        "attributes": {"tenant": [tenant]},
                        "groups": ["members"],
                    },
                ).raise_for_status()
                found = self._http.get(self._admin("/users"), params=query, headers=headers).json()
            subject = str(found[0]["id"])
            password = secrets.token_urlsafe(24)
            self._http.put(
                self._admin(f"/users/{subject}/reset-password"),
                headers=headers,
                json={"type": "password", "value": password, "temporary": False},
            ).raise_for_status()
            self._passwords[username] = password
            self._subjects[username] = subject
            return subject

    def token(self, username: str) -> str:
        with self._lock:
            cached = self._tokens.get(username)
            if cached and time.monotonic() - cached[0] < 40:
                return cached[1]
            resp = self._http.post(
                self.settings.token_url,
                data={
                    "grant_type": "password",
                    "client_id": TEST_CLIENT_ID,
                    "username": self.username(username),
                    "password": self._passwords[username],
                    "scope": "openid",
                },
            )
            resp.raise_for_status()
            token = str(resp.json()["access_token"])
            self._tokens[username] = (time.monotonic(), token)
            return token

    def forget_tokens(self) -> None:
        with self._lock:
            self._tokens.clear()

    def admin_client_secret(self) -> str:
        headers = self._admin_headers()
        clients = self._http.get(
            self._admin("/clients"),
            params={"clientId": self.settings.admin_client_id},
            headers=headers,
        ).json()
        secret = self._http.get(
            self._admin(f"/clients/{clients[0]['id']}/client-secret"), headers=headers
        ).json()
        return str(secret["value"])
