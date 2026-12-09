"""Guard, injection classifier, tool policy and model I/O (C6).

Retrieved text is data. It goes into the prompt inside delimiters and nothing in it
can widen what the request may do. Tool permissions live in ALLOWED_TOOLS in code;
no prompt text, system or retrieved, can grant one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol

from app.contracts.retrieval import Chunk

# Default deny. v1 exposes no tools to the model.
ALLOWED_TOOLS: frozenset[str] = frozenset()

UNTRUSTED_OPEN = "<untrusted_record"
UNTRUSTED_CLOSE = "</untrusted_record>"


class InjectionClassifier(Protocol):
    """Scores text for prompt injection. The deterministic fake and the trained
    scikit-learn model both implement this."""

    threshold: float

    def score(self, text: str) -> float:
        """Probability in [0, 1] that text is an injection attempt."""
        ...


class Verdict(StrEnum):
    ALLOW = "allow"
    FLAG = "flag"  # keep as data, audit it, never act on it
    BLOCK = "block"  # stop the request


@dataclass(frozen=True, slots=True)
class Prompt:
    system: str
    question: str
    context: tuple[Chunk, ...]


@dataclass(frozen=True, slots=True)
class ToolCall:
    name: str
    arguments: str


@dataclass(frozen=True, slots=True)
class ModelOutput:
    text: str
    citations: tuple[str, ...]  # chunk ids
    tool_calls: tuple[ToolCall, ...] = field(default=())


class ChatModel(Protocol):
    def generate(self, prompt: Prompt) -> ModelOutput: ...
