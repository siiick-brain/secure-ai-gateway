"""Fail if a tracked file looks like it holds a key or token.

Runs offline over `git ls-files`, so it needs no scanner download and no network.
It catches the common shapes (private key blocks, cloud and forge tokens, JWTs,
credentials in URLs). It does not catch a random hex secret pasted into a file;
those are kept out by secrets/ being ignored and generated per checkout.

A line can opt out with the marker `secret-scan: allow` when it holds a
deliberate synthetic value. Each such line should say why next to the marker.
"""

from __future__ import annotations

import re
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALLOW_MARKER = "secret-scan: allow"
MAX_BYTES = 1_000_000

PATTERNS: dict[str, re.Pattern[str]] = {
    "private key block": re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----"),
    "AWS access key id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "OpenAI-style key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b"),
    "Anthropic key": re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{32,}\b"),
    "JSON web token": re.compile(
        r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
    ),
    "credentials in URL": re.compile(r"\b[a-z][a-z0-9+.\-]*://[^\s/:@'\"]+:[^\s/@'\"{}$]{6,}@"),
}


def scan_text(text: str) -> list[tuple[int, str]]:
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        if ALLOW_MARKER in line:
            continue
        for name, pattern in PATTERNS.items():
            if pattern.search(line):
                findings.append((number, name))
    return findings


def tracked_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "-z"],  # noqa: S607  # git from PATH, fixed argv
        cwd=ROOT,
        capture_output=True,
        check=True,
    ).stdout
    return [ROOT / p for p in out.decode().split("\0") if p]


def scan(paths: Iterable[Path]) -> list[str]:
    problems = []
    for path in paths:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            continue
        data = path.read_bytes()
        if b"\0" in data[:8192]:
            continue  # binary
        for line, name in scan_text(data.decode("utf-8", errors="replace")):
            # Report the location and the kind only, never the matched value.
            problems.append(f"{path.relative_to(ROOT).as_posix()}:{line}: {name}")
    return problems


def main() -> int:
    problems = scan(tracked_files())
    print("\n".join(problems) if problems else "secret scan: no findings")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
