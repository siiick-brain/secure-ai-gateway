"""Create the local secret files Compose mounts, if they do not exist yet.

Values are random per checkout. They never leave secrets/, which Git ignores.
"""

from __future__ import annotations

import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "secrets"


def _write(name: str, value: str) -> None:
    path = ROOT / name
    if not path.exists():
        path.write_text(value + "\n", encoding="utf-8")


def main() -> None:
    ROOT.mkdir(exist_ok=True)
    _write("postgres_password", secrets.token_hex(24))
    _write("gateway_app_password", secrets.token_hex(24))
    _write("gateway_checkpointer_password", secrets.token_hex(24))
    _write("keycloak_admin_password", secrets.token_hex(24))
    admin = (ROOT / "keycloak_admin_password").read_text(encoding="utf-8").strip()
    _write(
        "keycloak.env", f"KC_BOOTSTRAP_ADMIN_USERNAME=admin\nKC_BOOTSTRAP_ADMIN_PASSWORD={admin}"
    )
    # Keycloak substitutes this into the realm import, and the gateway reads the
    # same value from its secret file to call the admin API for logouts.
    _write("keycloak_admin_client_secret", secrets.token_hex(32))
    client = (ROOT / "keycloak_admin_client_secret").read_text(encoding="utf-8").strip()
    _write("keycloak_client.env", f"GATEWAY_ADMIN_CLIENT_SECRET={client}")
    _write("hsm_so_pin", secrets.token_hex(32))
    _write("hsm_user_pin", secrets.token_hex(32))


if __name__ == "__main__":
    main()
