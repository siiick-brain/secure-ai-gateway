"""Fail unless every acceptance test in docs/contract-tests.md exists, runs and passes.

A skipped or expected-failure test counts as a failure here. The contracts are the
security promise of the gateway, so a test that was silenced is treated the same as a
test that was never written.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "docs" / "contract-tests.md"
REQUIRED_IDS = {"C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "D1"}
ROW = re.compile(r"^\|\s*(C\d|D\d)\s*\|\s*`?([\w/.\-]+\.py)`?\s*\|\s*`?(test_\w+)`?\s*\|")


def read_registry() -> list[tuple[str, str, str]]:
    rows = []
    for line in REGISTRY.read_text(encoding="utf-8").splitlines():
        m = ROW.match(line)
        if m:
            rows.append((m.group(1), m.group(2), m.group(3)))
    return rows


def main() -> int:
    rows = read_registry()
    problems = [f"{cid}: no registered test" for cid in sorted(REQUIRED_IDS - {r[0] for r in rows})]
    for cid, path, name in rows:
        source = ROOT / path
        if not source.is_file() or f"def {name}(" not in source.read_text(encoding="utf-8"):
            problems.append(f"{cid}: {path}::{name} does not exist")
    if problems:
        print("\n".join(problems))
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "junit.xml"
        nodeids = [f"{path}::{name}" for _, path, name in rows]
        subprocess.run(  # noqa: S603  # fixed argv, node ids come from the tracked registry
            [
                sys.executable,
                "-m",
                "pytest",
                "-p",
                "no:cacheprovider",
                "-o",
                "xfail_strict=true",
                f"--junitxml={report}",
                *nodeids,
            ],
            cwd=ROOT,
            check=False,
        )
        if not report.is_file():
            print("pytest produced no report")
            return 1
        # A parametrized test reports one case per variant ("name[variant]").
        # Every variant must pass.
        results: dict[str, list[str]] = {}
        for case in ET.parse(report).getroot().iter("testcase"):  # noqa: S314
            outcome = "passed"
            for child in case:
                if child.tag in {"failure", "error", "skipped"}:
                    outcome = child.tag
            base = str(case.get("name", "")).split("[", 1)[0]
            results.setdefault(base, []).append(outcome)

    for cid, path, name in rows:
        outcomes = results.get(name, ["not run"])
        bad = sorted({o for o in outcomes if o != "passed"})
        if bad:
            problems.append(f"{cid}: {path}::{name} {','.join(bad)}")
    print("\n".join(problems) if problems else f"contract gate: {len(rows)} tests passed")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
