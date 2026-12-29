"""The OpenAI-compatible provider against a live in-process HTTP server.

A fake server answers POST /chat/completions, so the real urllib transport, the
auth header, and the request/response translation all run end to end without a
real endpoint or an API key. Because the provider speaks the OpenAI standard,
proving it here proves it for every compatible host (Groq, Together, vLLM, …).
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from gauntlet_harness.providers.openai import OpenAIProvider
from gauntlet_harness.types import Role, ToolResult, ToolSpec, Turn


class _FakeOpenAI:
    """Answers /chat/completions with a queued sequence of assistant messages."""

    def __init__(self, messages: list[dict[str, Any]]) -> None:
        self._messages = messages
        self.requests: list[dict[str, Any]] = []
        self.auth: list[str] = []
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                server_self.requests.append(json.loads(self.rfile.read(length)))
                server_self.auth.append(self.headers.get("Authorization", ""))
                index = min(len(server_self.requests) - 1, len(server_self._messages) - 1)
                payload = {"choices": [{"message": server_self._messages[index]}]}
                body = json.dumps(payload).encode()
                self.send_response(200)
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
        return f"http://{host}:{port}/v1"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def fake_openai() -> Iterator[type]:
    servers: list[_FakeOpenAI] = []

    def make(messages: list[dict[str, Any]]) -> _FakeOpenAI:
        server = _FakeOpenAI(messages)
        servers.append(server)
        return server

    yield make  # type: ignore[misc]
    for server in servers:
        server.close()


def test_tool_call_round_trip(fake_openai: Any) -> None:
    server = fake_openai(
        [
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "read_file", "arguments": '{"path": "a.txt"}'},
                    }
                ],
            },
            {"role": "assistant", "content": "all done"},
        ]
    )
    provider = OpenAIProvider(model="gpt-4o-mini", base_url=server.base_url, api_key="sk-live")

    first = provider.respond(
        [Turn(role=Role.USER, text="read a.txt")], [ToolSpec("read_file", "d")]
    )
    assert first.tool_calls[0].name == "read_file"
    assert first.tool_calls[0].arguments == {"path": "a.txt"}

    conversation = [
        Turn(role=Role.USER, text="read a.txt"),
        first,
        Turn(role=Role.TOOL, tool_results=(ToolResult("read_file", "hello", call_id="call_1"),)),
    ]
    second = provider.respond(conversation, [ToolSpec("read_file", "d")])
    assert second.text == "all done"

    # the auth header really crossed the wire, and the tool result was sent back
    assert server.auth[0] == "Bearer sk-live"
    tool_messages = [m for m in server.requests[1]["messages"] if m["role"] == "tool"]
    assert tool_messages and tool_messages[0]["content"] == "hello"


def test_unreachable_endpoint_is_provider_error() -> None:
    from gauntlet_harness.providers.base import ProviderError

    provider = OpenAIProvider(model="x", base_url="http://127.0.0.1:1/v1", timeout=1.0)
    with pytest.raises(ProviderError, match="unreachable"):
        provider.respond([Turn(role=Role.USER, text="hi")], [])
