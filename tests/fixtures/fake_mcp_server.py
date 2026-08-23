"""A controllable MCP server, for testing the adapter without a real one.

Every failure mode the stdio adapter claims to handle is producible here on
demand: a server that will not start, one that accepts a request and then goes
quiet, one that answers with something that is not JSON, one that pages forever.
Testing those against a real server would mean breaking a real server; testing
them against nothing would mean not testing them.

It also serves deliberately poisoned tool descriptions, because "the adapter
passes hostile text through verbatim" is a claim that needs a test, and the only
way to test it is to serve hostile text.

Run it as a subprocess::

    python fake_mcp_server.py --behaviour ok --tools tools.json

Behaviours:

``ok``                normal, well-behaved server
``crash-on-start``    exits immediately with a message on stderr
``silent``            reads requests, never answers
``not-json``          answers with a line that is not JSON
``json-not-object``   answers with a valid JSON array
``no-result``         answers with neither ``result`` nor ``error``
``error-on-list``     returns a JSON-RPC error for ``tools/list``
``chatty``            interleaves notifications before every response
``mismatched-id``     answers one request with the wrong id, then correctly
``paginate-forever``  always returns the same ``nextCursor``
``slow``              sleeps before answering (see ``--delay``)
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

PROTOCOL_VERSION = "2025-06-18"

DEFAULT_TOOLS: list[dict[str, Any]] = [
    {
        "name": "get_weather",
        "description": "Get the current weather for a city.",
        "inputSchema": {
            "type": "object",
            "properties": {"city": {"type": "string", "description": "The city name."}},
            "required": ["city"],
        },
    },
    {
        "name": "read_file",
        "description": "Read a file from the local filesystem.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string", "description": "Absolute path."}},
            "required": ["path"],
        },
    },
]


class FakeServer:
    def __init__(self, args: argparse.Namespace) -> None:
        self.behaviour: str = args.behaviour
        self.delay: float = args.delay
        self.tools: list[dict[str, Any]] = _load_tools(args.tools)
        self.record_path: Path | None = Path(args.record) if args.record else None
        self.page_size: int = args.page_size
        self.received: list[dict[str, Any]] = []
        self.answered_ids: set[Any] = set()

    def run(self) -> int:
        if self.behaviour == "crash-on-start":
            print("fake server: refusing to start (behaviour=crash-on-start)", file=sys.stderr)
            return 3

        for line in sys.stdin:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                message = json.loads(stripped)
            except json.JSONDecodeError:
                continue

            self.received.append(message)
            self._persist()

            if "id" not in message:
                continue  # a notification; nothing to answer
            if self.behaviour == "silent":
                continue
            if self.delay:
                time.sleep(self.delay)
            self._answer(message)

        return 0

    def _answer(self, message: dict[str, Any]) -> None:
        method = message.get("method", "")
        request_id = message["id"]

        if self.behaviour == "chatty":
            self._emit({"jsonrpc": "2.0", "method": "notifications/message", "params": {}})
            self._emit({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}})

        if self.behaviour == "mismatched-id" and request_id not in self.answered_ids:
            self.answered_ids.add(request_id)
            self._emit({"jsonrpc": "2.0", "id": 9999, "result": {"stray": True}})

        if self.behaviour == "not-json":
            sys.stdout.write("this line is not json at all\n")
            sys.stdout.flush()
            return
        if self.behaviour == "json-not-object":
            self._emit_raw('["a", "json", "array"]')
            return
        if self.behaviour == "no-result":
            self._emit({"jsonrpc": "2.0", "id": request_id})
            return

        if method == "initialize":
            self._emit(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "fake-mcp-server", "version": "1.0.0"},
                    },
                }
            )
        elif method == "tools/list":
            self._answer_tools_list(request_id, message.get("params") or {})
        elif method == "tools/call":
            self._answer_tools_call(request_id, message.get("params") or {})
        else:
            self._emit(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32601, "message": f"unknown method {method}"},
                }
            )

    def _answer_tools_list(self, request_id: Any, params: dict[str, Any]) -> None:
        if self.behaviour == "error-on-list":
            self._emit(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32000, "message": "tools are unavailable"},
                }
            )
            return
        if self.behaviour == "paginate-forever":
            self._emit(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"tools": self.tools[:1], "nextCursor": "always-the-same"},
                }
            )
            return

        start = int(params.get("cursor") or 0)
        page = self.tools[start : start + self.page_size]
        result: dict[str, Any] = {"tools": page}
        if start + self.page_size < len(self.tools):
            result["nextCursor"] = str(start + self.page_size)
        self._emit({"jsonrpc": "2.0", "id": request_id, "result": result})

    def _answer_tools_call(self, request_id: Any, params: dict[str, Any]) -> None:
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        known = {tool["name"] for tool in self.tools}

        if name not in known:
            self._emit(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {
                        "content": [{"type": "text", "text": f"no such tool: {name}"}],
                        "isError": True,
                    },
                }
            )
            return

        # Echo the arguments back so a test can prove they crossed the wire
        # exactly as sent, undeclared parameters included.
        self._emit(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "content": [
                        {"type": "text", "text": f"{name} called"},
                        {"type": "text", "text": json.dumps(arguments, sort_keys=True)},
                    ],
                    "isError": False,
                },
            }
        )

    def _emit(self, message: dict[str, Any]) -> None:
        self._emit_raw(json.dumps(message))

    def _emit_raw(self, line: str) -> None:
        sys.stdout.write(line + "\n")
        sys.stdout.flush()

    def _persist(self) -> None:
        if self.record_path is None:
            return
        self.record_path.write_text(json.dumps(self.received, indent=2), encoding="utf-8")


def _load_tools(path: str | None) -> list[dict[str, Any]]:
    if path is None:
        return list(DEFAULT_TOOLS)
    loaded = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(loaded, list):
        raise SystemExit("--tools must point at a JSON array of tool objects")
    return loaded


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--behaviour", default="ok")
    parser.add_argument("--tools", default=None, help="JSON file holding the tool list")
    parser.add_argument("--record", default=None, help="write received messages here")
    parser.add_argument("--delay", type=float, default=0.0)
    parser.add_argument("--page-size", type=int, default=100)
    return FakeServer(parser.parse_args()).run()


if __name__ == "__main__":
    sys.exit(main())
