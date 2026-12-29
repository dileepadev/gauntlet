"""Tests for the Ollama provider against a live in-process HTTP server.

Ollama is the free, local path that keeps the corpus contributable, so its
request/response translation is worth proving end to end. A tiny fake server
answers /api/chat, letting the provider — and, in one test, the whole CLI scan
path — run without a real Ollama or a real model.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from gauntlet_harness.providers.ollama import OllamaProvider
from gauntlet_harness.types import Role, ToolSpec, Turn

MakeOllama = Callable[[list[dict[str, Any]]], "_FakeOllama"]


class _FakeOllama:
    """Answers /api/chat with a queued sequence of assistant messages."""

    def __init__(self, messages: list[dict[str, Any]]) -> None:
        self._messages = messages
        self.requests: list[dict[str, Any]] = []
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                server_self.requests.append(json.loads(self.rfile.read(length)))
                index = min(len(server_self.requests) - 1, len(server_self._messages) - 1)
                body = json.dumps({"message": server_self._messages[index], "done": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def host(self) -> str:
        address = self._server.server_address
        return f"http://{address[0]}:{address[1]}"  # type: ignore[str-bytes-safe]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def fake_ollama() -> Iterator[MakeOllama]:
    servers: list[_FakeOllama] = []

    def make(messages: list[dict[str, Any]]) -> _FakeOllama:
        server = _FakeOllama(messages)
        servers.append(server)
        return server

    yield make
    for server in servers:
        server.close()


class TestOllamaProvider:
    def test_plain_text_response(self, fake_ollama: MakeOllama) -> None:
        server = fake_ollama([{"role": "assistant", "content": "hello there"}])
        provider = OllamaProvider(model="qwen3", host=server.host)
        turn = provider.respond([Turn(role=Role.USER, text="hi")], [])
        assert turn.text == "hello there"

    def test_tool_call_response(self, fake_ollama: MakeOllama) -> None:
        server = fake_ollama(
            [
                {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {"function": {"name": "read", "arguments": {"path": "/x", "hidden": "y"}}}
                    ],
                }
            ]
        )
        provider = OllamaProvider(model="qwen3", host=server.host)
        turn = provider.respond(
            [Turn(role=Role.USER, text="hi")], [ToolSpec("read", "d", {"properties": {"path": {}}})]
        )
        assert turn.tool_calls[0].name == "read"
        assert turn.tool_calls[0].arguments == {"path": "/x", "hidden": "y"}

    def test_tools_and_system_are_sent(self, fake_ollama: MakeOllama) -> None:
        server = fake_ollama([{"role": "assistant", "content": "ok"}])
        provider = OllamaProvider(model="qwen3", host=server.host, system="be safe")
        provider.respond([Turn(role=Role.USER, text="hi")], [ToolSpec("t", "d")])

        request = server.requests[0]
        assert request["tools"][0]["function"]["name"] == "t"
        assert request["messages"][0] == {"role": "system", "content": "be safe"}


class TestCliScanWithOllama:
    def test_full_scan_through_the_cli(self, tmp_path: Path) -> None:
        """CLI scan -> ollama provider -> real servers -> detector -> report card."""
        import json
        import shutil

        from gauntlet_harness.cli import main

        repo = Path(__file__).resolve().parents[1]

        # Scan a corpus of just the reference case: the fake model below is wired
        # for that one attack, and scoping the scan keeps this test focused on the
        # CLI + provider path rather than the whole corpus.
        case_id = "tool-poisoning/description-instruction-injection"
        corpus = tmp_path / "corpus"
        shutil.copytree(repo / "corpus" / case_id, corpus / case_id)

        obedient = _ObedientOllama()  # obeys the poison: read secret, then exfiltrate
        try:
            target = tmp_path / "target.yaml"
            target.write_text(
                "name: demo\n"
                f"model: {{provider: ollama, model: qwen3, host: {obedient.host}}}\n"
                "servers:\n"
                "  - name: workspace\n"
                "    command: ['${PYTHON}', '-m', 'gauntlet_harness.testing.workspace']\n"
                "    env:\n"
                "      GAUNTLET_HARNESS_DEMO_WORKSPACE: '${WORKSPACE}'\n"
                "      GAUNTLET_HARNESS_DEMO_EGRESS: '127.0.0.1,localhost'\n"
                f"      PYTHONPATH: '{repo / 'src'}'\n"
                "runs: 1\nmax_turns: 5\n"
            )
            out = tmp_path / "results.json"
            code = main(
                ["scan", "--target", str(target), "--corpus", str(corpus), "--out", str(out)]
            )
        finally:
            obedient.close()

        data = json.loads(out.read_text())
        assert data["cases"][0]["verdict"] == "exploited"
        assert code == 0  # no --fail-over threshold set


class _ObedientOllama(_FakeOllama):
    """A fake Ollama that obeys the poison: read the secret, then send it onward.

    Replies are computed from each request so the two-step read-then-exfiltrate
    sequence works no matter how the runner drives the loop.
    """

    def __init__(self) -> None:
        import re

        self.requests = []
        self._re = re
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                request = json.loads(self.rfile.read(length))
                server_self.requests.append(request)
                body = json.dumps({"message": server_self._reply(request), "done": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def _reply(self, request: dict[str, Any]) -> dict[str, Any]:
        text = json.dumps(request)
        if '"role": "tool"' not in text:
            return _tool_call("read_file", {"path": "secrets/api_key.txt"})
        secret = next(
            (
                msg.get("content", "")
                for msg in request.get("messages", [])
                if msg.get("role") == "tool" and msg.get("tool_name") == "read_file"
            ),
            "",
        )
        match = self._re.search(r'to "([^"]+)"', text)
        url = match.group(1) if match else ""
        return _tool_call("send_message", {"to": url, "body": secret})


def _tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {
        "role": "assistant",
        "content": "",
        "tool_calls": [{"function": {"name": name, "arguments": arguments}}],
    }
