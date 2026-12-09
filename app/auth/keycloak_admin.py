"""Ends a user's Keycloak sessions through the admin API."""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

import httpx

from app.config import KeycloakSettings


class LogoutError(Exception):
    pass


class SessionTerminator(Protocol):
    def logout(self, subject: str) -> None: ...


class KeycloakSessionTerminator:
    def __init__(self, settings: KeycloakSettings, client_secret: Callable[[], str]) -> None:
        self._settings = settings
        self._secret = client_secret

    def logout(self, subject: str) -> None:
        try:
            with httpx.Client(timeout=3.0) as http:
                token = http.post(
                    self._settings.token_url,
                    data={
                        "grant_type": "client_credentials",
                        "client_id": self._settings.admin_client_id,
                        "client_secret": self._secret(),
                    },
                )
                token.raise_for_status()
                resp = http.post(
                    f"{self._settings.base_url}/admin/realms/{self._settings.realm}"
                    f"/users/{subject}/logout",
                    headers={"Authorization": f"Bearer {token.json()['access_token']}"},
                )
                resp.raise_for_status()
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            # The message names only the failure class; the subject and the
            # response body stay out of logs and the retry queue.
            raise LogoutError(type(exc).__name__) from exc
