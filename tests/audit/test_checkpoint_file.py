from __future__ import annotations

from pathlib import Path

from app.audit.checkpointer import Checkpoint, read_checkpoint_file


def test_signed_bytes_cover_only_the_four_fields() -> None:
    a = Checkpoint("t1", 5, "a" * 64, "2026-12-09T00:00:00.000000Z", "k1", "sig1")
    b = Checkpoint("t1", 5, "a" * 64, "2026-12-09T00:00:00.000000Z", "k2", "sig2")
    assert a.signed_bytes() == b.signed_bytes()
    assert a.signed_bytes() == (
        b'{"created_at":"2026-12-09T00:00:00.000000Z","entry_hash":"'
        + b"a" * 64
        + b'","seq":5,"tenant":"t1"}'
    )


def test_file_reader_keeps_bad_lines_visible(tmp_path: Path) -> None:
    good = Checkpoint("t1", 3, "b" * 64, "2026-12-09T00:00:00.000000Z", "k", "s")
    other = Checkpoint("t2", 4, "c" * 64, "2026-12-09T00:00:00.000000Z", "k", "s")
    path = tmp_path / "cp.jsonl"
    path.write_text(good.to_line() + other.to_line() + "{not json\n", encoding="utf-8")
    found = read_checkpoint_file(path, "t1")
    assert found[0] == good
    assert [c.seq for c in found] == [3, -1]
    assert read_checkpoint_file(tmp_path / "missing.jsonl", "t1") == []
