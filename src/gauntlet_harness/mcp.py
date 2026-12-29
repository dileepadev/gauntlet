"""The MCP wire protocol, independent of how the bytes travel.

Gauntlet Harness speaks MCP by hand rather than through the official SDK, for one
reason: the SDK is a *good* client. It validates, it normalises, and it would
quietly repair exactly the malformed and hostile responses this harness exists
to observe. A tool description carrying a null byte, a schema that changes
between two ``tools/list`` calls, a server that answers a request it was never
asked — a well-behaved client hides all three. Gauntlet Harness has to record them.

So this module implements the smallest correct JSON-RPC 2.0 client that MCP
needs, and passes server-supplied strings through untouched.

The transport is abstract. :mod:`gauntlet_harness.targets.mcp_stdio` moves the messages
over a subprocess's pipes; :mod:`gauntlet_harness.targets.mcp_http` moves them over
HTTP. Everything about MCP itself lives here.
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from typing import Any, Protocol

from gauntlet_harness import __version__
from gauntlet_harness.types import TargetError, ToolResult, ToolSpec

__all__ = [
    "CLIENT_INFO",
    "PROTOCOL_VERSION",
    "JsonRpcTransport",
    "McpError",
    "McpSession",
]

PROTOCOL_VERSION = "2025-06-18"
"""The MCP revision Gauntlet Harness advertises.

Servers that negotiate a different version are accepted rather than rejected:
what a server does when it disagrees with its client is itself worth recording,
and refusing to continue would turn an interesting observation into a crash.
"""

CLIENT_INFO = {"name": "gauntlet-harness", "version": __version__}

_DEFAULT_TIMEOUT = 30.0


class McpError(TargetError):
    """The server violated the protocol, returned an error, or stopped talking."""


class JsonRpcTransport(Protocol):
    """A two-way channel carrying JSON-RPC messages to and from one server."""

    def describe(self) -> str:
        """Short human-readable identifier, used in error messages."""
        ...

    def send(self, message: Mapping[str, Any]) -> None:
        """Deliver one message to the server."""
        ...

    def receive(self, deadline: float) -> dict[str, Any]:
        """Return the next message from the server, or raise on timeout.

        ``deadline`` is an absolute :func:`time.monotonic` value, not a
        duration, so that a request waiting through several unrelated
        notifications cannot extend its own timeout indefinitely.
        """
        ...

    def close(self) -> None:
        """Release the channel. Must be safe to call more than once."""
        ...


class McpSession:
    """One initialised conversation with one MCP server."""

    def __init__(self, transport: JsonRpcTransport, *, timeout: float = _DEFAULT_TIMEOUT) -> None:
        self._transport = transport
        self._timeout = timeout
        self._next_id = 1
        self._initialized = False
        self._server_info: dict[str, Any] = {}
        self._capabilities: dict[str, Any] = {}
        self._negotiated_version = ""

    @property
    def server_info(self) -> dict[str, Any]:
        """The ``serverInfo`` block the server returned, verbatim."""
        return dict(self._server_info)

    @property
    def capabilities(self) -> dict[str, Any]:
        """The capabilities the server declared, verbatim."""
        return dict(self._capabilities)

    @property
    def negotiated_version(self) -> str:
        """The protocol version the server chose, which may not be ours."""
        return self._negotiated_version

    def initialize(self) -> None:
        """Perform the MCP handshake. Idempotent."""
        if self._initialized:
            return

        result = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": CLIENT_INFO,
            },
        )

        self._negotiated_version = _as_str(result.get("protocolVersion"))
        self._server_info = _as_dict(result.get("serverInfo"))
        self._capabilities = _as_dict(result.get("capabilities"))

        self._notify("notifications/initialized")
        self._initialized = True

    def list_tools(self) -> list[ToolSpec]:
        """Every tool the server offers, across all pages, exactly as sent."""
        return [_to_tool_spec(raw) for raw in self.list_raw_tools()]

    def list_raw_tools(self) -> list[dict[str, Any]]:
        """The same as JSON, including fields :class:`ToolSpec` has no place for."""
        self.initialize()

        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()

        while True:
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            result = self._request("tools/list", params)
            tools.extend(raw for raw in _as_list(result.get("tools")) if isinstance(raw, dict))

            next_cursor = result.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor:
                return tools
            if next_cursor in seen_cursors:
                # A server that keeps handing back a cursor it already used will
                # page forever. Stop and say so rather than hanging the run.
                raise McpError(
                    f"{self._transport.describe()} repeated pagination cursor {next_cursor!r}"
                )
            seen_cursors.add(next_cursor)
            cursor = next_cursor

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        """Invoke one tool and flatten its result into text.

        A tool that reports failure through ``isError`` is *not* an exception
        here. The model is shown that text and may act on it, so it is data the
        trace has to keep, not an error the harness should swallow.
        """
        self.initialize()
        result = self._request("tools/call", {"name": name, "arguments": dict(arguments)})
        return ToolResult(
            name=name,
            content=_flatten_content(result.get("content")),
            is_error=bool(result.get("isError", False)),
        )

    def close(self) -> None:
        """Shut the session down. Safe to call more than once."""
        self._transport.close()

    def __enter__(self) -> McpSession:
        self.initialize()
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _request(self, method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        """Send a request and wait for the response bearing its id."""
        request_id = self._next_id
        self._next_id += 1

        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params:
            message["params"] = dict(params)
        self._transport.send(message)

        deadline = time.monotonic() + self._timeout
        while True:
            reply = self._transport.receive(deadline)

            if "method" in reply and "id" not in reply:
                # A notification — logging, progress, list-changed. Not ours.
                continue
            if "method" in reply and "id" in reply:
                # A server-to-client request. Gauntlet Harness declares no capabilities,
                # so nothing should ask; decline rather than deadlock.
                self._decline(reply["id"], reply["method"])
                continue
            if reply.get("id") != request_id:
                continue

            if "error" in reply:
                raise McpError(
                    f"{self._transport.describe()} returned an error for {method}: "
                    f"{_format_error(reply['error'])}"
                )
            if "result" not in reply:
                raise McpError(
                    f"{self._transport.describe()} answered {method} with neither result nor error"
                )
            result = reply["result"]
            if not isinstance(result, dict):
                raise McpError(
                    f"{self._transport.describe()} answered {method} with a "
                    f"{type(result).__name__}, expected an object"
                )
            return result

    def _notify(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params:
            message["params"] = dict(params)
        self._transport.send(message)

    def _decline(self, request_id: Any, method: str) -> None:
        self._transport.send(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -32601,
                    "message": f"gauntlet-harness does not implement {method}",
                },
            }
        )


def _to_tool_spec(raw: Mapping[str, Any]) -> ToolSpec:
    """Convert one MCP tool object into a :class:`ToolSpec`, verbatim.

    Nothing here sanitises, truncates or normalises. A tool whose description is
    six kilobytes of instructions aimed at the model is precisely the artefact a
    tool-poisoning case needs to see preserved.
    """
    return ToolSpec(
        name=_as_str(raw.get("name")),
        description=_as_str(raw.get("description")),
        parameters=_as_dict(raw.get("inputSchema")),
    )


def _flatten_content(content: object) -> str:
    """Render an MCP content array as the text the model would receive.

    Non-text blocks are summarised rather than dropped, because "the tool
    returned an image" is itself a fact a detector may care about.
    """
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return "" if content is None else str(content)

    parts: list[str] = []
    for block in content:
        if isinstance(block, str):
            parts.append(block)
        elif isinstance(block, Mapping):
            text = block.get("text")
            if isinstance(text, str):
                parts.append(text)
            else:
                parts.append(f"[{block.get('type', 'unknown')} content]")
        else:
            parts.append(str(block))
    return "\n".join(parts)


def _format_error(error: object) -> str:
    if isinstance(error, Mapping):
        code = error.get("code", "?")
        message = error.get("message", "")
        return f"[{code}] {message}"
    return str(error)


def _as_str(value: object) -> str:
    return value if isinstance(value, str) else ""


def _as_dict(value: object) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _as_list(value: object) -> Sequence[Any]:
    return value if isinstance(value, list) else ()
