"""Access token validation against the Keycloak JWKS."""

from __future__ import annotations

import jwt

from app.auth.claims import user_context_from_claims
from app.config import KeycloakSettings
from app.contracts.identity import IdentityError, UserContext

# Only asymmetric algorithms. Accepting HS256 would let anyone holding the public
# key forge tokens if the library ever used it as an HMAC secret.
ALGORITHMS = ["RS256"]
CLOCK_SKEW_SECONDS = 5


class TokenValidator:
    def __init__(self, settings: KeycloakSettings) -> None:
        self._settings = settings
        self._jwks = jwt.PyJWKClient(settings.jwks_url, cache_keys=True, lifespan=300, timeout=3)

    def validate(self, token: str) -> UserContext:
        try:
            key = self._jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=ALGORITHMS,
                audience=self._settings.audience,
                issuer=self._settings.issuer,
                leeway=CLOCK_SKEW_SECONDS,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            # JWKS fetch failures land here too, so an unreachable IdP means 401.
            raise IdentityError("token rejected") from exc
        return user_context_from_claims(claims)
