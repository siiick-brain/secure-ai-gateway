"""ChatModel adapter for a local Ollama server.

One non-streaming /api/chat call per request: the gateway releases nothing until
output validation, the second authorization check and the audit write have run,
so a stream would only be buffered anyway. Every failure (transport, timeout,
status, malformed body, reply outside the JSON format) raises ModelError, which
the agent maps to 503 with the model-error rule. Error messages never include
the reply or the prompt, since either can hold record text.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

import httpx

from app.agent.prompt import render_records
from app.contracts.guard import ModelOutput, Prompt, ToolCall

DEFAULT_BASE_URL = "http://ollama:11434"
DEFAULT_TIMEOUT_SECONDS = 60.0
# A reply far longer than any answer is more likely a runaway generation or a
# record being dumped back than a useful answer.
MAX_REPLY_CHARS = 32_000
_REPLY_KEYS = frozenset({"answer", "citations", "tool_calls"})
_TOOL_KEYS = frozenset({"name", "arguments"})
_SURROGATE = re.compile(r"[\ud800-\udfff]")


class ModelError(Exception):
    """The model could not produce a usable reply. Carries no reply text."""


class OllamaChatModel:
    """Implements app.contracts.guard.ChatModel."""

    def __init__(
        self,
        model: str,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
    ) -> None:
        if not model:
            raise ValueError("model name is required")
        self._model = model
        # The client never follows redirects: a redirect could send record text to
        # a host the deployment did not configure.
        self._client = client or httpx.Client(
            base_url=base_url, timeout=httpx.Timeout(timeout), follow_redirects=False
        )

    @classmethod
    def from_env(cls) -> OllamaChatModel:
        return cls(
            os.environ["OLLAMA_MODEL"],
            base_url=os.environ.get("OLLAMA_BASE_URL", DEFAULT_BASE_URL),
            timeout=float(os.environ.get("OLLAMA_TIMEOUT_SECONDS", DEFAULT_TIMEOUT_SECONDS)),
        )

    def close(self) -> None:
        self._client.close()

    def generate(self, prompt: Prompt) -> ModelOutput:
        body = {
            "model": self._model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0},
            "messages": [
                {"role": "system", "content": prompt.system},
                {"role": "user", "content": render_records(prompt)},
            ],
        }
        try:
            resp = self._client.post("/api/chat", json=body)
        except httpx.HTTPError as exc:
            raise ModelError(f"transport: {type(exc).__name__}") from None
        if resp.status_code != 200:
            raise ModelError(f"status {resp.status_code}")
        try:
            content = resp.json()["message"]["content"]
        except (ValueError, KeyError, TypeError):
            raise ModelError("malformed response body") from None
        if not isinstance(content, str):
            raise ModelError("malformed response body")
        return parse_reply(content)


def parse_reply(content: str) -> ModelOutput:
    """Parse the JSON reply format from the system prompt. Anything else is an
    error rather than a best-effort guess, so free text never passes as an answer."""
    if len(content) > MAX_REPLY_CHARS:
        raise ModelError("reply too long")
    try:
        data: Any = json.loads(content)
    except ValueError:
        raise ModelError("reply is not JSON") from None
    if not isinstance(data, dict) or set(data) != _REPLY_KEYS:
        raise ModelError("reply keys do not match the format")
    answer, citations, tool_calls = data["answer"], data["citations"], data["tool_calls"]
    if not isinstance(answer, str):
        raise ModelError("answer is not a string")
    if not isinstance(citations, list) or not all(isinstance(c, str) for c in citations):
        raise ModelError("citations is not a list of strings")
    # A \u escape in JSON can decode to a lone surrogate, which is not text the
    # client can receive.
    if _SURROGATE.search(answer) or any(_SURROGATE.search(c) for c in citations):
        raise ModelError("reply contains invalid unicode")
    if not isinstance(tool_calls, list):
        raise ModelError("tool_calls is not a list")
    calls = []
    for call in tool_calls:
        if not isinstance(call, dict) or set(call) != _TOOL_KEYS:
            raise ModelError("tool call does not match the format")
        if not isinstance(call["name"], str):
            raise ModelError("tool call name is not a string")
        args = call["arguments"]
        # Arguments are kept only so the call can be audited as denied; they are
        # never parsed for meaning.
        calls.append(
            ToolCall(
                name=call["name"], arguments=args if isinstance(args, str) else json.dumps(args)
            )
        )
    return ModelOutput(text=answer, citations=tuple(citations), tool_calls=tuple(calls))
