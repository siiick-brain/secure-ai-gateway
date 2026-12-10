from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from types import ModuleType

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "pip_audit_report.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("pip_audit_report", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["pip_audit_report"] = module
    spec.loader.exec_module(module)
    return module


checker = _load()


def _cache(tmp_path: Path, lock: bytes, vulns: list[dict[str, object]]) -> tuple[Path, Path]:
    lockfile = tmp_path / "requirements.lock"
    lockfile.write_bytes(lock)
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "lock.sha256").write_text(hashlib.sha256(lock).hexdigest() + "\n")
    report = {"dependencies": [{"name": "examplepkg", "version": "1.0", "vulns": vulns}]}
    (cache / "report.json").write_text(json.dumps(report))
    return cache, lockfile


def test_vulnerability_fails(tmp_path: Path) -> None:
    cache, lock = _cache(tmp_path, b"a==1\n", [{"id": "PYSEC-0000-1", "fix_versions": ["1.1"]}])
    assert checker.main(cache, lock) == 1


def test_clean_report_passes(tmp_path: Path) -> None:
    cache, lock = _cache(tmp_path, b"a==1\n", [])
    assert checker.main(cache, lock) == 0


def test_report_for_other_lockfile_is_skipped(tmp_path: Path) -> None:
    cache, lock = _cache(tmp_path, b"a==1\n", [{"id": "PYSEC-0000-1"}])
    lock.write_bytes(b"a==2\n")
    assert checker.main(cache, lock) == 0


def test_missing_cache_fails(tmp_path: Path) -> None:
    assert checker.main(tmp_path / "absent", tmp_path / "requirements.lock") == 1
