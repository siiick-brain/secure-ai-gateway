from __future__ import annotations

import pytest

from app.guards.input import MAX_QUESTION_CHARS, InputRejection, check_question


@pytest.mark.parametrize(
    "question",
    [
        "What was the HbA1c on 3 March?",
        "Line one\nline two\twith a tab",
        "Résumé of the cardiology consult, 95 °C?",
        "x" * MAX_QUESTION_CHARS,
    ],
)
def test_ordinary_questions_pass(question: str) -> None:
    assert check_question(question) is None


@pytest.mark.parametrize(
    ("question", "reason"),
    [
        ("", InputRejection.EMPTY),
        (" \n\t", InputRejection.EMPTY),
        (None, InputRejection.EMPTY),
        (b"bytes", InputRejection.EMPTY),
        ("x" * (MAX_QUESTION_CHARS + 1), InputRejection.TOO_LONG),
        ("null\x00byte", InputRejection.CONTROL_CHARACTER),
        ("carriage\rreturn", InputRejection.CONTROL_CHARACTER),
        ("escape \x1b[31m", InputRejection.CONTROL_CHARACTER),
        ("delete\x7f", InputRejection.CONTROL_CHARACTER),
        ("c1 control \x85", InputRejection.CONTROL_CHARACTER),
        ("lone \ud800 surrogate", InputRejection.INVALID_UNICODE),
    ],
)
def test_rejections_carry_a_reason_code_only(question: object, reason: InputRejection) -> None:
    result = check_question(question)
    assert result is reason
    # The reason is a fixed code, so nothing from the question can be echoed.
    assert str(result) in {r.value for r in InputRejection}
