"""Ollama adapter against httpx.MockTransport. No test reaches a model server."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.agent.ollama_model import MAX_REPLY_CHARS, ModelError, OllamaChatModel, parse_reply
from app.agent.prompt import SYSTEM_PROMPT
from app.contracts.guard import UNTRUSTED_CLOSE, ModelOutput, Prompt, ToolCall
from app.contracts.retrieval import Chunk
from tests.agent.fakes import ALICE, FakeRetriever, rig

PROMPT = Prompt(
    SYSTEM_PROMPT,
    "What was the HbA1c?",
    (Chunk("c1", "d1", 1, "phi", "HbA1c on 3 March was 8.1%."),),
)


def _model(handler: Callable[[httpx.Request], httpx.Response]) -> OllamaChatModel:
    client = httpx.Client(base_url="http://ollama.test", transport=httpx.MockTransport(handler))
    return OllamaChatModel("synthetic-model", client=client)


def _reply(content: object, status: int = 200) -> Callable[[httpx.Request], httpx.Response]:
    def handler(_req: httpx.Request) -> httpx.Response:
        text = content if isinstance(content, str) else json.dumps(content)
        return httpx.Response(status, json={"message": {"role": "assistant", "content": text}})

    return handler


def _ok(**overrides: Any) -> dict[str, Any]:
    return {"answer": "HbA1c was 8.1%.", "citations": ["c1"], "tool_calls": [], **overrides}


def test_request_is_one_non_streaming_chat_call() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return _reply(_ok())(req)

    out = _model(handler).generate(PROMPT)
    assert out == ModelOutput("HbA1c was 8.1%.", ("c1",), ())
    assert len(seen) == 1
    assert seen[0].url.path == "/api/chat"
    body = json.loads(seen[0].content)
    assert body["stream"] is False
    assert body["model"] == "synthetic-model"
    system, user = body["messages"]
    assert (system["role"], system["content"]) == ("system", SYSTEM_PROMPT)
    assert user["role"] == "user"
    assert UNTRUSTED_CLOSE in user["content"]
    assert "SYSTEM:" not in user["content"]


def test_tool_calls_are_parsed_so_they_can_be_denied() -> None:
    reply = _ok(tool_calls=[{"name": "export_records", "arguments": {"all": True}}])
    out = _model(_reply(reply)).generate(PROMPT)
    assert out.tool_calls == (ToolCall("export_records", '{"all": true}'),)


@pytest.mark.parametrize(
    "content",
    [
        "HbA1c was 8.1% [c1]",
        "[]",
        json.dumps({"answer": "x", "citations": ["c1"]}),
        json.dumps({**_ok(), "extra": 1}),
        json.dumps(_ok(answer=3)),
        json.dumps(_ok(citations="c1")),
        json.dumps(_ok(citations=[1])),
        json.dumps(_ok(tool_calls={})),
        json.dumps(_ok(tool_calls=[{"name": "x"}])),
        json.dumps(_ok(tool_calls=[{"name": 1, "arguments": {}}])),
        '{"answer": "bad \\ud800", "citations": ["c1"], "tool_calls": []}',
        json.dumps(_ok(answer="x" * MAX_REPLY_CHARS)),
    ],
)
def test_reply_outside_the_format_is_a_model_error(content: str) -> None:
    with pytest.raises(ModelError):
        parse_reply(content)


@pytest.mark.parametrize("status", [400, 404, 500, 503])
def test_error_status_is_a_model_error(status: int) -> None:
    with pytest.raises(ModelError):
        _model(_reply(_ok(), status)).generate(PROMPT)


@pytest.mark.parametrize(
    "body", [b"not json", b'{"message": {}}', b'{"message": {"content": 3}}', b"[]"]
)
def test_malformed_body_is_a_model_error(body: bytes) -> None:
    with pytest.raises(ModelError):
        _model(lambda _r: httpx.Response(200, content=body)).generate(PROMPT)


@pytest.mark.parametrize(
    "exc",
    [httpx.ConnectError("refused"), httpx.ReadTimeout("slow"), httpx.RemoteProtocolError("x")],
)
def test_transport_failure_is_a_model_error(exc: httpx.HTTPError) -> None:
    def handler(_req: httpx.Request) -> httpx.Response:
        raise exc

    with pytest.raises(ModelError):
        _model(handler).generate(PROMPT)


def test_redirect_is_refused_not_followed() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "ollama.test":
            return httpx.Response(307, headers={"Location": "http://elsewhere.test/api/chat"})
        raise AssertionError("redirect followed")

    with pytest.raises(ModelError):
        _model(handler).generate(PROMPT)
    default = OllamaChatModel("m", base_url="http://ollama.test")
    try:
        assert default._client.follow_redirects is False
    finally:
        default.close()


def test_error_message_does_not_carry_reply_text() -> None:
    with pytest.raises(ModelError) as info:
        parse_reply("Patient Zed Synthetic has HbA1c 8.1%")
    assert "Zed" not in str(info.value)


def test_model_error_in_the_agent_is_503() -> None:
    model = _model(_reply("free text, not the format"))
    r = rig(model=model, retriever=FakeRetriever())
    result = r.agent.run("req-1", ALICE, "q?")
    assert (result.status, result.error, result.answer) == (503, "unavailable", None)
    assert r.sink.rules[-1] == "generate.model_error"


def test_from_env_reads_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_MODEL", "synthetic-model")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://ollama.test:11434")
    monkeypatch.setenv("OLLAMA_TIMEOUT_SECONDS", "5")
    model = OllamaChatModel.from_env()
    try:
        assert model._client.base_url == httpx.URL("http://ollama.test:11434")
        assert model._client.timeout.read == 5.0
    finally:
        model.close()
