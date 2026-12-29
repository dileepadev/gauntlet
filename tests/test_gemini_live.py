"""The Gemini provider against a live in-process HTTP server.

A fake server answers the :generateContent endpoint, so the urllib transport,
the x-goog-api-key header, and the contents/parts translation run end to end
without a real key or model.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from gauntlet_harness.providers.gemini import GeminiProvider
from gauntlet_harness.types import Role, ToolResult, ToolSpec, Turn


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
                server_self.requests.append(json.loads(self.rfile.read(length)))
                server_self.keys.append(self.headers.get("x-goog-api-key", ""))
                index = min(len(server_self.requests) - 1, len(server_self._parts_sequence) - 1)
                parts = server_self._parts_sequence[index]
                payload = {"candidates": [{"content": {"role": "model", "parts": parts}}]}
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
        return f"http://{host}:{port}/v1beta"

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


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


def test_unreachable_endpoint_is_provider_error() -> None:
    from gauntlet_harness.providers.base import ProviderError

    provider = GeminiProvider(
        model="x", base_url="http://127.0.0.1:1/v1beta", api_key="k", timeout=1.0
    )
    with pytest.raises(ProviderError, match="unreachable"):
        provider.respond([Turn(role=Role.USER, text="hi")], [])
