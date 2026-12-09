"""docs/ownership.md assigns every listed path to exactly one owner."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OWNERS = {"identity", "retrieval", "agent", "crypto-audit", "evaluation", "platform"}


def _rows() -> list[tuple[str, str]]:
    rows = []
    for line in (ROOT / "docs" / "ownership.md").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\|\s*(`.+?)\s*\|\s*([\w-]+)\s*\|", line)
        if m:
            for path in re.findall(r"`([^`]+)`", m.group(1)):
                rows.append((path, m.group(2)))
    return rows


def test_each_path_has_one_known_owner() -> None:
    rows = _rows()
    paths = [p for p, _ in rows]
    assert len(paths) == len(set(paths))
    assert {o for _, o in rows} <= OWNERS


def test_top_level_directories_are_owned() -> None:
    # Only tracked paths count; secrets/, reports/ and virtualenvs are local.
    tracked = subprocess.run(
        ["git", "ls-files"],  # noqa: S607
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()
    top_dirs = {f.split("/")[0] for f in tracked if "/" in f}
    owned = {p.rstrip("/").split("/")[0] for p, _ in _rows()}
    assert top_dirs - {"app", "tests"} <= owned
