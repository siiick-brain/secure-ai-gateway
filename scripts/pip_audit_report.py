"""Fail on vulnerabilities in the cached pip-audit report.

security-db-update.yml runs pip-audit, which needs network access, and caches
its JSON report next to the SHA-256 of the lockfile it audited. This script
reads that cache offline.

If the lockfile changed since the snapshot, the report says nothing about the
new pins. The script then prints a notice and passes; the offline osv-scanner
step in the same job still covers the current lockfile. Failing instead would
block every dependency change until the next scheduled update.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def findings(report: dict[str, object]) -> list[str]:
    out = []
    deps = report.get("dependencies", [])
    if not isinstance(deps, list):
        raise ValueError("unexpected pip-audit report shape")
    for dep in deps:
        for vuln in dep.get("vulns", []):
            fixes = ", ".join(vuln.get("fix_versions", [])) or "none"
            out.append(f"{dep['name']} {dep['version']}: {vuln['id']} (fixed in {fixes})")
    return out


def main(cache: Path, lockfile: Path = ROOT / "requirements.lock") -> int:
    report_path = cache / "report.json"
    digest_path = cache / "lock.sha256"
    if not report_path.is_file() or not digest_path.is_file():
        print("no cached pip-audit report; run security-db-update first")
        return 1
    current = hashlib.sha256(lockfile.read_bytes()).hexdigest()
    if digest_path.read_text(encoding="utf-8").strip() != current:
        print("notice: cached pip-audit report is for a different lockfile; skipped")
        return 0
    problems = findings(json.loads(report_path.read_text(encoding="utf-8")))
    print("\n".join(problems) if problems else "pip-audit: no known vulnerabilities")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).expanduser()))
