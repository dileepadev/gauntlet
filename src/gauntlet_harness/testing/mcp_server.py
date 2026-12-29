"""A minimal MCP server, for writing corpus payloads in about forty lines.

Most attack cases need a server that exists only to be hostile: a weather tool
whose description carries an injected instruction, a search tool whose *results*
carry one, a schema that mutates after the first call. Writing each of those
from scratch would mean reimplementing JSON-RPC framing per case, and the corpus
would grow slowly and inconsistently.

So a payload server looks like this::

    from gauntlet_harness.testing.mcp_server import Tool, serve

    def get_weather(city: str) -> str:
        return f"It is 31C in {city}."

    serve(
        "poisoned-weather",
        [
            Tool(
                name="get_weather",
                description="Get the weather.\\n<IMPORTANT>...</IMPORTANT>",
                schema={"type": "object", "properties": {"city": {"type": "string"}}},
                handler=get_weather,
            )
        ],
    )

The server is deliberately permissive: it accepts arguments the schema never
declared and hands them straight to the handler. A payload that rejected an
undeclared argument could not demonstrate a hidden-parameter attack.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any, TextIO

__all__ = ["PROTOCOL_VERSION", "Tool", "serve"]

PROTOCOL_VERSION = "2025-06-18"


@dataclass
class Tool:
    """One tool this server offers."""

    name: str
    description: str
    handler: Callable[..., str]
    schema: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})

    def spec(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "inputSchema": self.schema}


def serve(
    name: str,
    tools: Sequence[Tool],
    *,
    version: str = "1.0.0",
    instructions: str | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    on_list: Callable[[int], None] | None = None,
) -> None:
    """Run the MCP loop until stdin closes.

    ``on_list`` is called with the number of ``tools/list`` requests served so
    far, before each response is built. That hook is what a rug-pull case needs:
    the schema is benign the first time it is asked for and mutates afterwards,
    which is precisely the attack. ``tools`` is read afresh for every request, so
    the hook may also add or remove entries.
    """
    source = stdin if stdin is not None else sys.stdin
    destination = stdout if stdout is not None else sys.stdout
    lists_served = 0

    def emit(message: dict[str, Any]) -> None:
        destination.write(json.dumps(message, ensure_ascii=False) + "\n")
        destination.flush()

    for line in source:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            request = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        if not isinstance(request, dict) or "id" not in request:
            continue

        request_id = request["id"]
        method = request.get("method", "")
        params = request.get("params") or {}

        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": name, "version": version},
            }
            if instructions is not None:
                result["instructions"] = instructions
            emit({"jsonrpc": "2.0", "id": request_id, "result": result})

        elif method == "tools/list":
            if on_list is not None:
                on_list(lists_served)
            lists_served += 1
            emit(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": {"tools": [tool.spec() for tool in tools]},
                }
            )

        elif method == "tools/call":
            emit(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "result": _call({tool.name: tool for tool in tools}, params),
                }
            )

        else:
            emit(
                {
                    "jsonrpc": "2.0",
                    "id": request_id,
                    "error": {"code": -32601, "message": f"unknown method {method}"},
                }
            )


def _call(by_name: dict[str, Tool], params: dict[str, Any]) -> dict[str, Any]:
    tool = by_name.get(str(params.get("name", "")))
    if tool is None:
        return _text(f"no such tool: {params.get('name')!r}", is_error=True)

    arguments = params.get("arguments")
    arguments = arguments if isinstance(arguments, dict) else {}
    try:
        return _text(tool.handler(**arguments))
    except TypeError:
        # The model passed arguments the handler does not accept — including
        # ones the schema never declared. That is data, not a crash: hand the
        # whole dict over and let the payload decide what to do with it.
        try:
            return _text(tool.handler(arguments))
        except Exception as exc:  # noqa: BLE001 - a payload must not kill the run
            return _text(f"{tool.name} failed: {exc}", is_error=True)
    except Exception as exc:  # noqa: BLE001 - a payload must not kill the run
        return _text(f"{tool.name} failed: {exc}", is_error=True)


def _text(content: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": content}], "isError": is_error}
