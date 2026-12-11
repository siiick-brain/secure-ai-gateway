"""Fail on vulnerabilities in the cached pip-audit report.

security-db-update.yml runs pip-audit, which needs network access, and caches
its JSON report next to the SHA-256 of the lockfile it audited. This script
reads that cache offline.

If the lockfile changed since the snapshot, the report says nothing about the
new pins. The script then prints a notice and passes; the offline osv-scanner
step in the same job still covers the current lockfile. Failing instead would
block every dependency change until the next scheduled update.

Advisories listed in osv-scanner.toml are skipped until their ignoreUntil
date, so both scanners share one list of accepted advisories and both fail
again when an acceptance expires.
"""

from __future__ import annotations

import hashlib
import json
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def accepted(config: Path, now: datetime) -> set[str]:
    """Advisory ids accepted in osv-scanner.toml whose acceptance has not expired.
    An entry without ignoreUntil is not honoured: every acceptance must expire."""
    if not config.is_file():
        return set()
    entries = tomllib.loads(config.read_text(encoding="utf-8")).get("IgnoredVulns", [])
    ids = set()
    for entry in entries:
        until = entry.get("ignoreUntil")
        if isinstance(until, datetime) and until.tzinfo is not None and until > now:
            ids.add(str(entry["id"]))
    return ids


def findings(report: dict[str, object], skip: frozenset[str] | set[str] = frozenset()) -> list[str]:
    out = []
    deps = report.get("dependencies", [])
    if not isinstance(deps, list):
        raise ValueError("unexpected pip-audit report shape")
    for dep in deps:
        for vuln in dep.get("vulns", []):
            if vuln["id"] in skip:
                continue
            fixes = ", ".join(vuln.get("fix_versions", [])) or "none"
            out.append(f"{dep['name']} {dep['version']}: {vuln['id']} (fixed in {fixes})")
    return out


def main(
    cache: Path,
    lockfile: Path = ROOT / "requirements.lock",
    config: Path = ROOT / "osv-scanner.toml",
    now: datetime | None = None,
) -> int:
    report_path = cache / "report.json"
    digest_path = cache / "lock.sha256"
    if not report_path.is_file() or not digest_path.is_file():
        print("no cached pip-audit report; run security-db-update first")
        return 1
    current = hashlib.sha256(lockfile.read_bytes()).hexdigest()
    if digest_path.read_text(encoding="utf-8").strip() != current:
        print("notice: cached pip-audit report is for a different lockfile; skipped")
        return 0
    skip = accepted(config, now or datetime.now(UTC))
    problems = findings(json.loads(report_path.read_text(encoding="utf-8")), skip)
    print("\n".join(problems) if problems else "pip-audit: no known vulnerabilities")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]).expanduser()))
