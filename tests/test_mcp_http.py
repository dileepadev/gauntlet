"""Tests for the MCP HTTP transport's body parsing.

The HTTP adapter's distinctive job is reading two response framings — a single
JSON object and a Server-Sent Events stream — and tracking a server-assigned
session id. Those are unit-testable without a live server, which is what these
do; the full request path is covered against the fake stdio server elsewhere.
"""

from __future__ import annotations

import pytest

from gauntlet_harness.mcp import McpError
from gauntlet_harness.targets.mcp_http import HttpTransport, _parse_body, _parse_sse


class TestBodyParsing:
    def test_single_json_object(self) -> None:
        messages = _parse_body('{"jsonrpc":"2.0","id":1,"result":{}}', "application/json", "x")
        assert messages == [{"jsonrpc": "2.0", "id": 1, "result": {}}]

    def test_json_batch(self) -> None:
        body = '[{"id":1,"result":{}},{"id":2,"result":{}}]'
        assert len(_parse_body(body, "application/json", "x")) == 2

    def test_empty_body_is_no_messages(self) -> None:
        assert _parse_body("", "application/json", "x") == []

    def test_non_json_body_raises(self) -> None:
        with pytest.raises(McpError, match="not JSON"):
            _parse_body("<html>error</html>", "application/json", "x")

    def test_json_scalar_raises(self) -> None:
        with pytest.raises(McpError, match="where an object was required"):
            _parse_body("42", "application/json", "x")

    def test_sse_stream(self) -> None:
        body = (
            'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"a":1}}\n\n'
            'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/x"}\n\n'
        )
        messages = _parse_body(body, "text/event-stream", "x")
        assert len(messages) == 2
        assert messages[0]["result"] == {"a": 1}

    def test_sse_multiline_data(self) -> None:
        body = 'data: {"jsonrpc":"2.0",\ndata: "id":1,"result":{}}\n\n'
        assert _parse_sse(body, "x")[0]["id"] == 1

    def test_sse_invalid_json_raises(self) -> None:
        with pytest.raises(McpError, match="SSE event that is not JSON"):
            _parse_sse("data: not json\n\n", "x")


class TestTransport:
    def test_empty_url_is_rejected(self) -> None:
        from gauntlet_harness.targets.base import TargetError

        with pytest.raises(TargetError, match="needs a url"):
            HttpTransport("")

    def test_describe(self) -> None:
        assert HttpTransport("http://x/mcp", label="weather").describe() == "weather"

    def test_send_after_close_refused(self) -> None:
        transport = HttpTransport("http://127.0.0.1:1/mcp")
        transport.close()
        with pytest.raises(McpError, match="closed"):
            transport.send({"jsonrpc": "2.0", "method": "ping"})
