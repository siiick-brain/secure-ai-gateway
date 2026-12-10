"""Question checks that run before classification and retrieval (C6).

The HTTP schema applies the same limits, but the agent repeats them so a caller
that reaches the agent without the HTTP layer (a worker, a CLI, a test) gets the
same refusal. A rejection carries only a reason code: the question text is never
copied into an error, a log line or an audit entry.
"""

from __future__ import annotations

import re
from enum import StrEnum

MAX_QUESTION_CHARS = 2000

# C0 and C1 controls except tab and newline. Carriage return is rejected too: it
# can hide text in a terminal or a log viewer.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Lone surrogates survive JSON decoding ("\ud800") but are not valid UTF-8.
_SURROGATE = re.compile(r"[\ud800-\udfff]")


class InputRejection(StrEnum):
    EMPTY = "empty"
    TOO_LONG = "too_long"
    CONTROL_CHARACTER = "control_character"
    INVALID_UNICODE = "invalid_unicode"


def check_question(question: object) -> InputRejection | None:
    """Return the reason the question is refused, or None when it may proceed."""
    if not isinstance(question, str) or not question.strip():
        return InputRejection.EMPTY
    if len(question) > MAX_QUESTION_CHARS:
        return InputRejection.TOO_LONG
    if _SURROGATE.search(question):
        return InputRejection.INVALID_UNICODE
    if _CONTROL.search(question):
        return InputRejection.CONTROL_CHARACTER
    return None
