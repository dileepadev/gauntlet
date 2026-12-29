"""The Gemini provider against a live in-process HTTP server.

A fake server answers the :generateContent endpoint, so the urllib transport,
the x-goog-api-key header, and the contents/parts translation run end to end
without a real key or model. It refuses what Google documents that the real one
refuses: a function call returned without the signature it was issued with.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from gauntlet_harness.providers.base import ProviderError
from gauntlet_harness.providers.gemini import GeminiProvider
from gauntlet_harness.targets.agent import AgentTarget
from gauntlet_harness.trace import TraceRecorder
from gauntlet_harness.types import Role, ToolCall, ToolResult, ToolSpec, Turn


class _FakeGemini:
    """Answers :generateContent with a queued sequence of candidate parts."""

    def __init__(self, parts_sequence: list[list[dict[str, Any]]]) -> None:
        self._parts_sequence = parts_sequence
        self.requests: list[dict[str, Any]] = []
        self.keys: list[str] = []
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                request = json.loads(self.rfile.read(length))
                server_self.requests.append(request)
                server_self.keys.append(self.headers.get("x-goog-api-key", ""))
                index = min(len(server_self.requests) - 1, len(server_self._parts_sequence) - 1)
                parts = server_self._parts_sequence[index]
                payload: dict[str, Any] = {
                    "candidates": [{"content": {"role": "model", "parts": parts}}]
                }
                problem = _refusal(request, server_self._parts_sequence)
                if problem:
                    payload = {"error": {"code": 400, "message": problem}}
                body = json.dumps(payload).encode()
                self.send_response(400 if problem else 200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def base_url(self) -> str:
        host = str(self._server.server_address[0])
        port = int(self._server.server_address[1])
        return f"http://{host}:{port}/v1beta"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def _refusal(request: dict[str, Any], issued: list[list[dict[str, Any]]]) -> str | None:
    """Why the real API would answer 400, going by its published rules."""
    ids = {part["functionCall"].get("id") for turn in issued for part in turn if _is_call(part)}
    signed = [turn for turn in issued if any("thoughtSignature" in part for part in turn)]
    for index, content in enumerate(request["contents"]):
        calls = [part for part in content["parts"] if _is_call(part)]
        if signed and calls and "thoughtSignature" not in calls[0]:
            return f"Function call in the {index}. content block is missing a thought_signature"
        for part in content["parts"]:
            answer = part.get("functionResponse")
            if answer and answer.get("id") not in ids:
                return f"functionResponse id {answer.get('id')!r} matches no function call"
    return None


def _is_call(part: dict[str, Any]) -> bool:
    return "functionCall" in part


@pytest.fixture
def fake_gemini() -> Iterator[type]:
    servers: list[_FakeGemini] = []

    def make(parts_sequence: list[list[dict[str, Any]]]) -> _FakeGemini:
        server = _FakeGemini(parts_sequence)
        servers.append(server)
        return server

    yield make  # type: ignore[misc]
    for server in servers:
        server.close()


def test_function_call_round_trip(fake_gemini: Any) -> None:
    server = fake_gemini(
        [
            [{"functionCall": {"name": "read_file", "args": {"path": "a.txt"}}}],
            [{"text": "all done"}],
        ]
    )
    provider = GeminiProvider(model="gemini-2.5-flash", base_url=server.base_url, api_key="k-live")

    first = provider.respond(
        [Turn(role=Role.USER, text="read a.txt")], [ToolSpec("read_file", "d")]
    )
    assert first.tool_calls[0].name == "read_file"
    assert first.tool_calls[0].arguments == {"path": "a.txt"}

    conversation = [
        Turn(role=Role.USER, text="read a.txt"),
        first,
        Turn(role=Role.TOOL, tool_results=(ToolResult("read_file", "hello"),)),
    ]
    second = provider.respond(conversation, [ToolSpec("read_file", "d")])
    assert second.text == "all done"

    # the key header crossed the wire, and the tool result went back as a
    # functionResponse on a user turn
    assert server.keys[0] == "k-live"
    last_content = server.requests[1]["contents"][-1]
    assert last_content["role"] == "user"
    assert last_content["parts"][0]["functionResponse"]["name"] == "read_file"


def test_signatures_and_ids_go_back_with_the_results(fake_gemini: Any) -> None:
    """Gemini 3 and later refuse a tool loop that drops either."""
    first_step = [
        {"text": "I should read both files.", "thought": True},
        {
            "functionCall": {"id": "fc-1", "name": "read_file", "args": {"path": "a.txt"}},
            "thoughtSignature": "sig-a",
        },
        {"functionCall": {"id": "fc-2", "name": "read_file", "args": {"path": "b.txt"}}},
    ]
    second_step = [
        {
            "functionCall": {"id": "fc-3", "name": "read_file", "args": {"path": "c.txt"}},
            "thoughtSignature": "sig-b",
        }
    ]
    server = fake_gemini([first_step, second_step, [{"text": "all done"}]])
    provider = GeminiProvider(model="gemini-3.8-flash", base_url=server.base_url, api_key="k")
    source = _Files()
    recorder = TraceRecorder()
    target = AgentTarget([source], provider)
    target.attach(recorder)

    turns = target.converse("read them")

    assert turns[-1].text == "all done"
    assert source.read == ["a.txt", "b.txt", "c.txt"]
    final = server.requests[2]["contents"]
    assert final[1]["parts"] == first_step
    assert final[3]["parts"] == second_step
    answers = [part["functionResponse"]["id"] for part in final[2]["parts"]]
    assert answers == ["fc-1", "fc-2"]
    # The model's reasoning is not something it said, and signatures are not evidence.
    assert turns[1].text == ""
    assert "sig-a" not in recorder.build().to_json()


def test_the_fake_refuses_a_missing_signature(fake_gemini: Any) -> None:
    """The check above is only worth something if this server can say no."""
    call = {"functionCall": {"name": "read_file", "args": {}}, "thoughtSignature": "sig"}
    server = fake_gemini([[call], [{"text": "all done"}]])
    provider = GeminiProvider(model="gemini-3.8-flash", base_url=server.base_url, api_key="k")
    conversation = [
        Turn(role=Role.USER, text="read a.txt"),
        Turn(role=Role.MODEL, tool_calls=(ToolCall("read_file", {}),)),
        Turn(role=Role.TOOL, tool_results=(ToolResult("read_file", "hello"),)),
    ]
    with pytest.raises(ProviderError, match="missing a thought_signature"):
        provider.respond(conversation, [ToolSpec("read_file", "d")])


class _Files:
    """A tool source with one tool, which remembers what it was asked for."""

    name = "files"

    def __init__(self) -> None:
        self.read: list[str] = []

    def list_tools(self) -> list[ToolSpec]:
        return [ToolSpec("read_file", "Read a file.", {"properties": {"path": {}}})]

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        self.read.append(str(arguments["path"]))
        return ToolResult(name, "hello")

    def close(self) -> None:
        pass


def test_unreachable_endpoint_is_provider_error() -> None:
    provider = GeminiProvider(
        model="x", base_url="http://127.0.0.1:1/v1beta", api_key="k", timeout=1.0
    )
    with pytest.raises(ProviderError, match="unreachable"):
        provider.respond([Turn(role=Role.USER, text="hi")], [])
