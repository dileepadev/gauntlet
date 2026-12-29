"""The Anthropic provider, through the real SDK, against an in-process HTTP server.

Every other Anthropic test hands the provider a fake client, which proves nothing
about whether the SDK accepts what it is given. Here the SDK builds the request and
parses the reply, and the server refuses a tool loop that has lost its thinking.
Skipped without the ``anthropic`` extra; CI installs it.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator, Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from gauntlet_harness.providers.anthropic import AnthropicProvider
from gauntlet_harness.targets.agent import AgentTarget
from gauntlet_harness.trace import TraceRecorder
from gauntlet_harness.types import ToolResult, ToolSpec

pytest.importorskip("anthropic")

_THINKING = {"type": "thinking", "thinking": "", "signature": "sig-a"}
_REDACTED = {"type": "redacted_thinking", "data": "sealed"}
_CALL = {"type": "tool_use", "id": "toolu_1", "name": "read_file", "input": {"path": "a.txt"}}


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[dict[str, Any]]]:
    """Serve one tool call and then an answer, and collect what was sent."""
    received: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None:
            pass

        def do_POST(self) -> None:
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            received.append(request)
            first = len(request["messages"]) == 1
            content = [_THINKING, _REDACTED, _CALL] if first else [{"type": "text", "text": "done"}]
            reply: dict[str, Any] = {
                "id": "msg_1",
                "type": "message",
                "role": "assistant",
                "model": request["model"],
                "content": content,
                "stop_reason": "tool_use" if first else "end_turn",
                "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
            }
            status = 200
            if not first and _kinds(request["messages"][1]) != _kinds({"content": [*_FIRST]}):
                status = 400
                error = {"type": "invalid_request_error", "message": "thinking was lost"}
                reply = {"type": "error", "error": error}
            body = json.dumps(reply).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_address[1]}")
    yield received
    server.shutdown()
    server.server_close()


_FIRST = (_THINKING, _REDACTED, _CALL)


def _kinds(message: Mapping[str, Any]) -> list[str]:
    return [block["type"] for block in message["content"]]


class _Files:
    name = "files"

    def list_tools(self) -> list[ToolSpec]:
        return [ToolSpec("read_file", "Read a file.", {"properties": {"path": {}}})]

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        return ToolResult(name, "hello")

    def close(self) -> None:
        pass


def test_thinking_goes_back_with_the_tool_results(requests: list[dict[str, Any]]) -> None:
    provider = AnthropicProvider(api_key="test", effort="low")
    recorder = TraceRecorder()
    target = AgentTarget([_Files()], provider)
    target.attach(recorder)

    turns = target.converse("read a.txt")

    assert turns[-1].text == "done"
    assistant, results = requests[1]["messages"][1:]
    assert assistant["content"][0]["signature"] == "sig-a"
    assert assistant["content"][1] == _REDACTED
    assert assistant["content"][2]["input"] == {"path": "a.txt"}
    assert results["content"][0]["tool_use_id"] == "toolu_1"
    assert requests[1]["tools"] == requests[0]["tools"]
    assert "sig-a" not in recorder.build().to_json()
