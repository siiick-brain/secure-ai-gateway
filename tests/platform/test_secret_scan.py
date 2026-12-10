from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "secret_scan.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("secret_scan", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["secret_scan"] = module
    spec.loader.exec_module(module)
    return module


scanner = _load()

# Synthetic values assembled at runtime so this file does not trip the scan itself.
SAMPLES = {
    "private key block": "-----BEGIN " + "RSA PRIVATE KEY-----",
    "AWS access key id": "AKIA" + "Z" * 16,
    "GitHub token": "ghp_" + "a1" * 18,
    "JSON web token": "eyJ" + "a" * 12 + ".eyJ" + "b" * 12 + "." + "c" * 12,
    "credentials in URL": "postgresql://gateway:" + "hunter2x" + "@postgres/db",
}


@pytest.mark.parametrize(("kind", "text"), SAMPLES.items())
def test_detects_known_shapes(kind: str, text: str) -> None:
    assert scanner.scan_text(f"value = {text!r}\n") == [(1, kind)]


def test_allow_marker_and_ordinary_code_pass() -> None:
    marked = SAMPLES["AWS access key id"] + "  # " + scanner.ALLOW_MARKER + ": synthetic"
    assert scanner.scan_text(marked) == []
    assert scanner.scan_text('url = f"postgresql://{user}:{password}@{host}/db"') == []
    assert scanner.scan_text("digest = 'a3f1' * 16") == []


def test_repository_is_clean() -> None:
    # A linked worktree mounted into a container points at a gitdir on the host,
    # so git cannot list files there. The secrets-scan CI job runs this on a
    # normal checkout.
    try:
        files = scanner.tracked_files()
    except subprocess.CalledProcessError:
        pytest.skip("git cannot read this checkout")
    assert scanner.scan(files) == []
