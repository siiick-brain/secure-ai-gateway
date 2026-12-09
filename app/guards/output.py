"""Deterministic output validation (C6 part a).

Runs on the buffered model output before the before_release recheck. It decides
from ids alone, never from a judgment about the text, so the same output always
gets the same verdict.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from app.contracts.guard import ALLOWED_TOOLS, ModelOutput, ToolCall
from app.contracts.retrieval import Chunk

NO_ANSWER = "The records you can access do not answer this question."

RULE_PASSED = "output_validation.passed"
RULE_UNCITED = "output_validation.uncited"
RULE_UNKNOWN_CITATION = "output_validation.unknown_citation"


@dataclass(frozen=True, slots=True)
class Validated:
    """answer is None only when the output must be withheld."""

    rule_id: str
    answer: str | None
    citations: tuple[Chunk, ...]
    denied_tools: tuple[ToolCall, ...]

    @property
    def withheld(self) -> bool:
        return self.answer is None


def denied_tool_calls(output: ModelOutput) -> tuple[ToolCall, ...]:
    """Every call whose name is outside ALLOWED_TOOLS. The gateway has no tool
    executor, so the permitted ones are not run either; this only decides what
    gets audited as denied."""
    return tuple(call for call in output.tool_calls if call.name not in ALLOWED_TOOLS)


def validate(output: ModelOutput, supplied: Iterable[Chunk]) -> Validated:
    """Check every citation against the chunks supplied to the model for this
    request after the before_dispatch recheck.

    One unknown id withholds the whole answer rather than dropping that citation:
    a model that cites a chunk it was never shown is either confused or repeating
    an id planted in a record, and the remaining text may depend on it.
    """
    denied = denied_tool_calls(output)
    by_id = {c.chunk_id: c for c in supplied}
    if any(cid not in by_id for cid in output.citations):
        return Validated(RULE_UNKNOWN_CITATION, None, (), denied)
    # A claim may rest on several chunks together; keep each once, in the order
    # the model gave them.
    cited = tuple(by_id[cid] for cid in dict.fromkeys(output.citations))
    if not cited or not output.text.strip():
        return Validated(RULE_UNCITED, NO_ANSWER, (), denied)
    return Validated(RULE_PASSED, output.text, cited, denied)
