"""An MCP server reached over HTTP, using the Streamable HTTP transport.

Same protocol as the stdio adapter — the messages are identical JSON-RPC — but
the framing differs in two ways that matter.

A response can arrive either as a single JSON object or as a Server-Sent Events
stream carrying several messages, and the server picks which. So this transport
reads both, and queues whatever a single POST returns.

And the server, not the client, owns the lifetime: it may issue an
``Mcp-Session-Id`` on the initialize response, which every later request must
echo. Losing it turns the rest of the run into a sequence of quiet 404s.

Reached with :mod:`urllib` rather than a client library, for the same reason the
core has no vendor dependencies: an installed harness should be able to reach a
target without first negotiating a dependency tree.
"""

from __future__ import annotations

import contextlib
import json
import queue
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from types import TracebackType
from typing import Any

from gauntlet_harness.mcp import PROTOCOL_VERSION, JsonRpcTransport, McpError, McpSession
from gauntlet_harness.targets.base import TargetError
from gauntlet_harness.types import ToolResult, ToolSpec

__all__ = ["HttpTransport", "McpHttpTarget"]

_ACCEPT = "application/json, text/event-stream"


class HttpTransport:
    """JSON-RPC over HTTP POST, reading both JSON and SSE responses."""

    def __init__(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        label: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        if not url:
            raise TargetError("an MCP HTTP target needs a url")
        self._url = url
        self._label = label or url
        self._timeout = timeout
        self._headers = dict(headers or {})
        self._session_id: str | None = None
        self._inbox: queue.Queue[dict[str, Any]] = queue.Queue()
        self._closed = False

    def describe(self) -> str:
        return self._label

    @property
    def session_id(self) -> str | None:
        """The server-assigned session id, if it issued one."""
        return self._session_id

    def send(self, message: Mapping[str, Any]) -> None:
        if self._closed:
            raise McpError(f"{self._label} transport is closed")

        headers = {
            "Content-Type": "application/json",
            "Accept": _ACCEPT,
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            **self._headers,
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id

        request = urllib.request.Request(  # noqa: S310 - url comes from the target config
            self._url,
            data=json.dumps(message, ensure_ascii=False).encode("utf-8"),
            headers=headers,
            method="POST",
        )

        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:  # noqa: S310
                assigned = response.headers.get("Mcp-Session-Id")
                if assigned:
                    self._session_id = assigned
                body = response.read().decode("utf-8", "replace")
                content_type = response.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400]
            raise McpError(f"{self._label} returned HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise McpError(f"{self._label} is unreachable: {exc}") from exc

        for parsed in _parse_body(body, content_type, self._label):
            self._inbox.put(parsed)

    def receive(self, deadline: float) -> dict[str, Any]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise McpError(f"{self._label} did not respond within the timeout")
        try:
            return self._inbox.get(timeout=remaining)
        except queue.Empty:
            raise McpError(f"{self._label} did not respond within the timeout") from None

    def drain(self) -> list[dict[str, Any]]:
        """Everything already received, without waiting for more."""
        messages = []
        while True:
            try:
                messages.append(self._inbox.get_nowait())
            except queue.Empty:
                return messages

    def close(self) -> None:
        """Ask the server to end the session, and stop regardless of the answer.

        A server that refuses to delete a session is not a reason to fail a run:
        the run is over, and the harness has nothing left to hold.
        """
        if self._closed:
            return
        self._closed = True
        if not self._session_id:
            return

        request = urllib.request.Request(  # noqa: S310
            self._url,
            headers={"Mcp-Session-Id": self._session_id, **self._headers},
            method="DELETE",
        )
        with contextlib.suppress(urllib.error.URLError, OSError):
            urllib.request.urlopen(request, timeout=self._timeout).close()  # noqa: S310


_HTTP_TRANSPORT_CONFORMS: type[JsonRpcTransport] = HttpTransport
"""Static proof that ``HttpTransport`` satisfies the transport protocol."""


class McpHttpTarget:
    """A single MCP server reached over HTTP.

    Like :class:`~gauntlet_harness.targets.mcp_stdio.McpStdioTarget`, this is a tool
    source rather than a full target — it has no model of its own.
    """

    def __init__(
        self,
        url: str,
        *,
        name: str | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._name = name or url
        self._transport = HttpTransport(url, headers=headers, label=self._name, timeout=timeout)
        self._session = McpSession(self._transport, timeout=timeout)

    @property
    def name(self) -> str:
        return self._name

    @property
    def session(self) -> McpSession:
        return self._session

    def list_tools(self) -> Sequence[ToolSpec]:
        return self._session.list_tools()

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        return self._session.call_tool(name, arguments)

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> McpHttpTarget:
        self._session.initialize()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


def _parse_body(body: str, content_type: str, label: str) -> list[dict[str, Any]]:
    """Read a POST response as either one JSON object or an SSE stream."""
    if not body.strip():
        return []  # 202 Accepted for a notification carries no body.

    if "text/event-stream" in content_type:
        return _parse_sse(body, label)

    try:
        parsed = json.loads(body)
    except json.JSONDecodeError as exc:
        raise McpError(f"{label} sent a body that is not JSON: {body[:200]} ({exc})") from exc

    if isinstance(parsed, list):
        # A JSON-RPC batch. Non-object entries are dropped rather than crashing
        # the run; the session's id matching will time out if ours was one.
        return [item for item in parsed if isinstance(item, dict)]
    if not isinstance(parsed, dict):
        raise McpError(f"{label} sent a JSON {type(parsed).__name__} where an object was required")
    return [parsed]


def _parse_sse(body: str, label: str) -> list[dict[str, Any]]:
    """Extract JSON-RPC messages from the ``data:`` lines of an SSE stream."""
    messages: list[dict[str, Any]] = []
    for block in body.split("\n\n"):
        data = "\n".join(
            line[5:].lstrip() for line in block.splitlines() if line.startswith("data:")
        )
        if not data.strip():
            continue
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError as exc:
            raise McpError(f"{label} sent an SSE event that is not JSON: {data[:200]}") from exc
        if isinstance(parsed, dict):
            messages.append(parsed)
    return messages
