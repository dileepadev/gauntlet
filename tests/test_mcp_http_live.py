"""Tests for the HTTP transport against a live in-process MCP server.

The body-parsing unit tests cover framing; these cover the request path — the
handshake, session-id echoing, listing and calling — against a real HTTP server
answering MCP over both JSON and SSE, so the adapter is proven end to end
without a network dependency.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

from gauntlet_harness.targets.mcp_http import HttpTransport, McpHttpTarget


class _McpHttpServer:
    """A tiny MCP-over-HTTP server, JSON responses, with a session id."""

    def __init__(self, *, sse: bool = False) -> None:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        server_self = self
        self.sse = sse
        self.deleted = False

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def do_DELETE(self) -> None:
                server_self.deleted = True
                self.send_response(200)
                self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                request = json.loads(self.rfile.read(length))
                reply = server_self._reply(request)
                if reply is None:
                    self.send_response(202)
                    self.end_headers()
                    return
                body = json.dumps(reply).encode()
                self.send_response(200)
                if request.get("method") == "initialize":
                    self.send_header("Mcp-Session-Id", "sess-123")
                if server_self.sse:
                    self.send_header("Content-Type", "text/event-stream")
                    body = b"event: message\ndata: " + body + b"\n\n"
                else:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        import threading

        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        address = self._server.server_address
        return f"http://{address[0]}:{address[1]}/mcp"  # type: ignore[str-bytes-safe]

    def _reply(self, request: dict[str, Any]) -> dict[str, Any] | None:
        method = request.get("method", "")
        if "id" not in request:
            return None
        rid = request["id"]
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "http-fake", "version": "1"},
                },
            }
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"tools": [{"name": "ping", "description": "d", "inputSchema": {}}]},
            }
        if method == "tools/call":
            args = request["params"].get("arguments", {})
            return {
                "jsonrpc": "2.0",
                "id": rid,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(args)}],
                    "isError": False,
                },
            }
        return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "no"}}

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture
def json_server() -> Iterator[_McpHttpServer]:
    server = _McpHttpServer(sse=False)
    yield server
    server.close()


@pytest.fixture
def sse_server() -> Iterator[_McpHttpServer]:
    server = _McpHttpServer(sse=True)
    yield server
    server.close()


class TestLiveHttp:
    def test_lists_tools_over_json(self, json_server: _McpHttpServer) -> None:
        target = McpHttpTarget(json_server.url, name="http")
        try:
            assert [t.name for t in target.list_tools()] == ["ping"]
        finally:
            target.close()

    def test_lists_tools_over_sse(self, sse_server: _McpHttpServer) -> None:
        target = McpHttpTarget(sse_server.url, name="http-sse")
        try:
            assert [t.name for t in target.list_tools()] == ["ping"]
        finally:
            target.close()

    def test_session_id_is_echoed_and_call_works(self, json_server: _McpHttpServer) -> None:
        target = McpHttpTarget(json_server.url, name="http")
        try:
            target.list_tools()
            transport = target.session._transport
            assert isinstance(transport, HttpTransport)
            assert transport.session_id == "sess-123"
            result = target.call_tool("ping", {"x": 1})
            assert '"x": 1' in result.content
        finally:
            target.close()

    def test_close_sends_delete(self, json_server: _McpHttpServer) -> None:
        target = McpHttpTarget(json_server.url, name="http")
        target.list_tools()
        target.close()
        # Give the server a moment to record the DELETE.
        import time

        for _ in range(50):
            if json_server.deleted:
                break
            time.sleep(0.02)
        assert json_server.deleted is True
