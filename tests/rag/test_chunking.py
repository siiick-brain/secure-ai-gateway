from __future__ import annotations

from app.rag.chunking import MAX_CHUNK_CHARS, chunk_text


def test_paragraphs_become_chunks_with_whitespace_collapsed() -> None:
    text = "First   line\nstill first.\n\n\n  Second paragraph.  \n\n \n"
    assert chunk_text(text) == ["First line still first.", "Second paragraph."]


def test_empty_text_has_no_chunks() -> None:
    assert chunk_text("") == []
    assert chunk_text("\n\n   \n") == []


def test_long_paragraph_splits_on_sentences_within_the_limit() -> None:
    sentence = "Synthetic finding number {} is stable on review."
    para = " ".join(sentence.format(i) for i in range(60))
    chunks = chunk_text(para)
    assert len(chunks) > 1
    assert all(len(c) <= MAX_CHUNK_CHARS for c in chunks)
    assert " ".join(chunks) == para
    assert all(c.endswith(".") for c in chunks)


def test_single_sentence_longer_than_the_limit_is_kept_whole() -> None:
    # Splitting mid-sentence would cut a finding in half; one oversized chunk is
    # the lesser problem.
    word = "x" * (MAX_CHUNK_CHARS + 10)
    assert chunk_text(word) == [word]
