"""Crypto hooks the contract harness calls (D1)."""

from __future__ import annotations

import json
import os
import secrets
import tempfile
import warnings
from collections.abc import Iterator
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sqlalchemy import MetaData, select
from sqlalchemy.exc import SAWarning

from app.config import read_secret
from app.contracts.keys import KeyProvider
from app.crypto.hsm import HsmSession
from app.crypto.hsm_provider import DbActiveVersion, HsmKeyProvider
from app.crypto.rotation import KeyRotator, versions_in_use
from tests.crypto import hsm_session, log_capture

if TYPE_CHECKING:
    from tests.contract.stack_impl import StackImpl


def make_key_provider() -> KeyProvider:
    log_capture.install()
    # Each stack gets its own KEK labels in the shared session token, so every
    # stack starts at kek-v1 like a fresh deployment.
    prefix = f"stack-{secrets.token_hex(6)}/"
    return HsmKeyProvider(HsmSession(hsm_session.config(prefix)))


def _rotator(stack: StackImpl, keys: Any, **kwargs: Any) -> KeyRotator:
    return KeyRotator(stack.engine("keys"), keys, **kwargs)


def rotate_keys(stack: StackImpl) -> None:
    _rotator(stack, stack.keys, probe=stack.pauses.hit).rotate()


def restart_gateway(stack: StackImpl) -> None:
    """Close the HSM sessions under every worker and background job, which is
    what a killed process leaves behind, then start fresh ones. A job still
    parked at a pause point fails on its next HSM call instead of finishing."""
    from tests.audit import contract_support as audit_support

    old_keys, old_signer = stack.keys, stack.signer
    old_keys.close()
    old_signer.close()
    with stack._lock:
        stack.workers.clear()
    stack.keys = HsmKeyProvider(
        HsmSession(hsm_session.config(old_keys.label_prefix)),
        DbActiveVersion(stack.engine("keys")),
    )
    stack.signer = audit_support.make_signer()
    _rotator(stack, stack.keys).reconcile()


def _count_value(value: Any, needle: str) -> int:
    if value is None:
        return 0
    if isinstance(value, bytes | bytearray | memoryview):
        return bytes(value).count(needle.encode())
    if isinstance(value, str):
        return value.count(needle)
    if isinstance(value, dict | list):
        return json.dumps(value, ensure_ascii=False).count(needle)
    return str(value).count(needle)


def _scan_tree(root: Path, needle: bytes) -> int:
    count = 0
    for dirpath, _dirs, files in os.walk(root, onerror=lambda _e: None):
        for name in files:
            try:
                count += (Path(dirpath) / name).read_bytes().count(needle)
            except OSError:
                continue
    return count


def _scan_database(stack: StackImpl, needle: str) -> Iterator[tuple[str, int]]:
    meta = MetaData()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SAWarning)  # pgvector's type is unknown to reflection
        meta.reflect(bind=stack.owner)
    with stack.owner.connect() as conn:
        for table in meta.sorted_tables:
            total = 0
            for row in conn.execute(select(table)):
                total += sum(_count_value(v, needle) for v in row)
            yield f"db.{table.name}", total


def find_plaintext(stack: StackImpl, text: str) -> dict[str, int]:
    from tests.audit.contract_support import checkpoint_file

    needle = text.encode()
    found = dict(_scan_database(stack, text))
    found["logs"] = sum(line.count(text) for line in log_capture.lines())
    cp_file = checkpoint_file(stack)
    found["audit_checkpoint_file"] = cp_file.read_bytes().count(needle) if cp_file.exists() else 0
    found["temp"] = _scan_tree(Path(tempfile.gettempdir()), needle)
    found["softhsm_token"] = _scan_tree(hsm_session.token_dir(), needle)
    found["model_input_capture"] = sum(
        prompt.count(text) for prompts in stack.captures.values() for prompt in prompts
    )
    return found


def hsm_pins(stack: StackImpl) -> tuple[str, str]:
    return read_secret(hsm_session.SO_PIN_FILE), read_secret(hsm_session.USER_PIN_FILE)


def kek_versions_in_use(stack: StackImpl) -> set[int]:
    return versions_in_use(stack.owner)
