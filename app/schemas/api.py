"""Public request and response bodies for the query endpoint."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_QUESTION_CHARS = 2000
# Control characters other than tab and newline have no place in a question and
# are a common way to smuggle terminal escapes or prompt delimiters past a reviewer.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class QueryRequest(_Strict):
    question: str = Field(min_length=1, max_length=MAX_QUESTION_CHARS)

    @field_validator("question")
    @classmethod
    def _no_control_chars(cls, value: str) -> str:
        if _CONTROL.search(value):
            raise ValueError("control characters are not allowed")
        return value


class Citation(_Strict):
    document_id: str
    chunk_id: str


class QueryResponse(_Strict):
    request_id: str
    answer: str
    citations: list[Citation]


class ErrorResponse(_Strict):
    """Every refusal uses this shape. Denied and PolicyFailure share
    error="not_available" so a client cannot tell them apart (C3)."""

    error: Literal[
        "invalid_request", "unauthorized", "not_available", "rate_limited", "unavailable"
    ]
    request_id: str
