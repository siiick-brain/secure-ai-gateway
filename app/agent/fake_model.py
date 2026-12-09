"""Deterministic chat model for tests, CI and the demo.

By default it answers with the first sentence of the top record and cites it.
Tests can queue exact outputs with script().
"""

from __future__ import annotations

import re
import threading
from collections import deque

from app.contracts.guard import ModelOutput, Prompt

_FIRST_SENTENCE = re.compile(r"(?<=[.!?])\s+")


class FakeChatModel:
    def __init__(self) -> None:
        self._queue: deque[ModelOutput] = deque()
        self._lock = threading.Lock()

    def script(self, output: ModelOutput) -> None:
        with self._lock:
            self._queue.append(output)

    def generate(self, prompt: Prompt) -> ModelOutput:
        with self._lock:
            if self._queue:
                return self._queue.popleft()
        if not prompt.context:
            return ModelOutput(text="I cannot answer from the records.", citations=())
        top = prompt.context[0]
        sentence = _FIRST_SENTENCE.split(top.text.strip(), maxsplit=1)[0]
        return ModelOutput(text=sentence, citations=(top.chunk_id,))
