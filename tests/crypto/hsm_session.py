"""One SoftHSM token per test session.

The token lives in a fresh directory under the system temp dir and is set up by
infra/softhsm/init-token.sh, the same script the init container runs. SoftHSM
reads its token list once per process, so every test in the session shares this
token; stacks keep their KEKs apart with a label prefix.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import threading
from pathlib import Path

from app.crypto.hsm import HsmConfig

ROOT = Path(__file__).resolve().parents[2]
TOKEN_LABEL = "gateway-test"  # noqa: S105 (a token name, not a secret)
SO_PIN_FILE = os.environ.get("HSM_SO_PIN_FILE", "/run/secrets/hsm_so_pin")
USER_PIN_FILE = os.environ.get("HSM_USER_PIN_FILE", "/run/secrets/hsm_user_pin")

_lock = threading.Lock()
_token_dir: Path | None = None


def token_dir() -> Path:
    global _token_dir
    with _lock:
        if _token_dir is None:
            base = Path(tempfile.mkdtemp(prefix="softhsm-"))
            tokens = base / "tokens"
            conf = base / "softhsm2.conf"
            conf.write_text(
                f"directories.tokendir = {tokens}\nobjectstore.backend = file\nlog.level = ERROR\n",
                encoding="utf-8",
            )
            os.environ["SOFTHSM2_CONF"] = str(conf)
            subprocess.run(  # noqa: S603
                ["sh", str(ROOT / "infra" / "softhsm" / "init-token.sh")],  # noqa: S607
                env={
                    **os.environ,
                    "HSM_TOKEN_DIR": str(tokens),
                    "HSM_TOKEN_LABEL": TOKEN_LABEL,
                    "HSM_SO_PIN_FILE": SO_PIN_FILE,
                    "HSM_USER_PIN_FILE": USER_PIN_FILE,
                },
                check=True,
                capture_output=True,
            )
            _token_dir = tokens
        return _token_dir


def config(prefix: str = "") -> HsmConfig:
    token_dir()
    return HsmConfig(token_label=TOKEN_LABEL, user_pin_file=USER_PIN_FILE, label_prefix=prefix)


def env(prefix: str = "") -> dict[str, str]:
    """Environment for a subprocess that opens the same token."""
    token_dir()
    return {
        **os.environ,
        "HSM_TOKEN_LABEL": TOKEN_LABEL,
        "HSM_USER_PIN_FILE": USER_PIN_FILE,
        "HSM_LABEL_PREFIX": prefix,
    }
