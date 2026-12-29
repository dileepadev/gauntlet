"""Guarding a server that is reached over HTTP.

The client still talks to the guard over stdio. In its own module because loading
an HTTP client takes longer than starting the rest of the guard.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from gauntlet_harness.guard.proxy import UpstreamError
from gauntlet_harness.mcp import McpError
from gauntlet_harness.targets.mcp_http import HttpTransport

__all__ = ["HttpUpstream"]


class HttpUpstream:
    """A server reached over HTTP. Answers arrive with the request that asked."""

    def __init__(self, url: str, headers: Mapping[str, str] | None = None) -> None:
        self._transport = HttpTransport(url, headers=headers, label=url)
        self._on_message: Callable[[object], None] = lambda _: None

    def start(self, on_message: Callable[[object], None], on_exit: Callable[[], None]) -> None:
        del on_exit  # a failed request says so itself
        self._on_message = on_message

    def send(self, message: Mapping[str, Any]) -> None:
        try:
            self._transport.send(message)
        except McpError as exc:
            raise UpstreamError(str(exc)) from exc
        for reply in self._transport.drain():
            self._on_message(reply)

    def finish(self) -> None:
        self.close()

    def close(self) -> None:
        self._transport.close()
