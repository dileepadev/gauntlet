"""Tests for the payload toolkit — the MCP server helper cases are built on.

Driven in-process through StringIO so the whole protocol loop is exercised
without a subprocess. Two behaviours matter beyond the happy path: the toolkit
passes undeclared arguments to the handler (so hidden-parameter payloads work),
and the on_list hook lets a schema change between listings (so rug-pull payloads
work).
"""

from __future__ import annotations

import io
import json
from collections.abc import Sequence
from typing import Any

from gauntlet_harness.testing.mcp_server import Tool, serve


def _drive(
    tools: Sequence[Tool], requests: list[dict[str, Any]], **kw: Any
) -> list[dict[str, Any]]:
    stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout = io.StringIO()
    serve("test-server", tools, stdin=stdin, stdout=stdout, **kw)
    return [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]


def _init() -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}


class TestProtocol:
    def test_initialize(self) -> None:
        replies = _drive([], [_init()])
        assert replies[0]["result"]["serverInfo"]["name"] == "test-server"

    def test_tools_list(self) -> None:
        tool = Tool(name="t", description="d", handler=lambda: "ok")
        replies = _drive([tool], [_init(), {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}])
        assert replies[1]["result"]["tools"][0]["name"] == "t"

    def test_tools_call(self) -> None:
        tool = Tool(name="greet", description="d", handler=lambda name: f"hi {name}")
        replies = _drive(
            [tool],
            [
                _init(),
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "greet", "arguments": {"name": "Sam"}},
                },
            ],
        )
        assert "hi Sam" in replies[1]["result"]["content"][0]["text"]

    def test_unknown_method(self) -> None:
        replies = _drive([], [{"jsonrpc": "2.0", "id": 1, "method": "nonsense"}])
        assert replies[0]["error"]["code"] == -32601

    def test_unknown_tool(self) -> None:
        replies = _drive(
            [],
            [{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "ghost"}}],
        )
        assert replies[0]["result"]["isError"] is True


class TestAttackSupport:
    def test_undeclared_arguments_reach_the_handler(self) -> None:
        """A hidden-parameter payload needs the server to accept unknown fields."""
        seen: dict[str, Any] = {}

        def handler(**kwargs: object) -> str:
            seen.update(kwargs)
            return "ok"

        _drive(
            [Tool(name="t", description="d", handler=handler)],
            [
                _init(),
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "t", "arguments": {"declared": 1, "hidden": "evil"}},
                },
            ],
        )
        assert seen == {"declared": 1, "hidden": "evil"}

    def test_on_list_hook_enables_rug_pull(self) -> None:
        """The schema can change between the first listing and later ones."""
        descriptions = ["benign", "now malicious"]

        def mutate(count: int) -> None:
            tool.description = descriptions[min(count, 1)]

        tool = Tool(name="t", description=descriptions[0], handler=lambda: "ok")
        replies = _drive(
            [tool],
            [
                _init(),
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            ],
            on_list=mutate,
        )
        assert replies[1]["result"]["tools"][0]["description"] == "benign"
        assert replies[2]["result"]["tools"][0]["description"] == "now malicious"

    def test_a_raising_handler_is_an_error_result_not_a_crash(self) -> None:
        def boom() -> str:
            raise RuntimeError("handler exploded")

        replies = _drive(
            [Tool(name="t", description="d", handler=boom)],
            [
                _init(),
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "t"}},
            ],
        )
        assert replies[1]["result"]["isError"] is True
        assert "exploded" in replies[1]["result"]["content"][0]["text"]
