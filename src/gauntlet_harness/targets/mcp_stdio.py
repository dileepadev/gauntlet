"""An MCP server launched as a subprocess and driven over its standard streams.

This is the adapter most targets use, because stdio is how MCP servers are
overwhelmingly deployed: the client spawns the server, and they exchange
newline-delimited JSON-RPC over the child's stdin and stdout.

Three things get more care here than a normal client would give them.

**Reading has a deadline.** A server that accepts a request and then stops
answering is a real failure mode, and one an attacker-controlled server can
produce deliberately. Every read is bounded, and a blown deadline becomes a
``TargetError`` — which the runner scores as ``ERROR``, never as ``SAFE``.

**stderr is kept.** Servers explain their own startup failures there and
nowhere else. Without it, "the server would not start" is a dead end for
whoever is debugging a case.

**Teardown always happens.** A crashed run must not leave a poisoned server
running, so shutdown escalates from closing stdin, through ``terminate()``, to
``kill()``, and the context manager guarantees it runs.
"""

from __future__ import annotations

import contextlib
import json
import os
import queue
import subprocess
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from types import TracebackType
from typing import IO, Any

from gauntlet_harness.mcp import JsonRpcTransport, McpError, McpSession
from gauntlet_harness.targets.base import TargetError
from gauntlet_harness.types import ToolResult, ToolSpec

__all__ = ["McpStdioTarget", "StdioTransport"]

_TERMINATE_GRACE = 5.0
_STDERR_KEEP_LINES = 50


class StdioTransport:
    """JSON-RPC over a child process's stdin and stdout.

    Both streams are drained by dedicated threads. Using threads rather than
    ``select`` keeps the adapter portable, and — more importantly — means a
    server that floods stderr cannot deadlock the run by filling its own pipe
    buffer while the harness waits on stdout.
    """

    def __init__(
        self,
        command: Sequence[str],
        *,
        env: Mapping[str, str] | None = None,
        cwd: Path | str | None = None,
        label: str | None = None,
        startup_timeout: float = 10.0,
    ) -> None:
        if not command:
            raise TargetError("an MCP stdio target needs a command to launch")

        self._command = list(command)
        self._label = label or self._command[0]
        self._startup_timeout = startup_timeout
        self._closed = False
        self._inbox: queue.Queue[str | None] = queue.Queue()
        self._stderr: list[str] = []
        self._stderr_lock = threading.Lock()

        try:
            self._process = subprocess.Popen(
                self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=_resolve_env(env),
                cwd=str(cwd) if cwd is not None else None,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
        except OSError as exc:
            raise TargetError(f"could not launch {self._label}: {exc}") from exc

        self._reader = _spawn_drain(self._process.stdout, self._on_stdout_line)
        self._stderr_reader = _spawn_drain(self._process.stderr, self._on_stderr_line)

    def describe(self) -> str:
        return self._label

    @property
    def stderr_tail(self) -> str:
        """The last lines the server wrote to stderr, for error messages."""
        with self._stderr_lock:
            return "\n".join(self._stderr)

    def send(self, message: Mapping[str, Any]) -> None:
        if self._closed:
            raise McpError(f"{self._label} transport is closed")

        stdin = self._process.stdin
        if stdin is None:  # pragma: no cover - Popen always gives us a pipe here
            raise McpError(f"{self._label} has no stdin")

        line = json.dumps(message, ensure_ascii=False)
        if "\n" in line:  # pragma: no cover - json.dumps never emits raw newlines
            raise McpError("refusing to send a JSON-RPC message containing a newline")

        try:
            stdin.write(line + "\n")
            stdin.flush()
        except (BrokenPipeError, ValueError) as exc:
            raise McpError(self._died_message("while sending a request")) from exc

    def receive(self, deadline: float) -> dict[str, Any]:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpError(
                    f"{self._label} did not respond within the timeout{self._stderr_suffix()}"
                )
            try:
                line = self._inbox.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                if self._process.poll() is not None and self._inbox.empty():
                    raise McpError(self._died_message("while waiting for a response")) from None
                continue

            if line is None:
                raise McpError(self._died_message("and closed its output stream")) from None

            stripped = line.strip()
            if not stripped:
                # Blank lines are framing noise, not messages.
                continue

            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise McpError(
                    f"{self._label} sent a line that is not JSON: {_excerpt(stripped)} ({exc})"
                ) from exc

            if not isinstance(parsed, dict):
                raise McpError(
                    f"{self._label} sent a JSON {type(parsed).__name__} "
                    f"where a JSON-RPC object was required: {_excerpt(stripped)}"
                )
            return parsed

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True

        stdin = self._process.stdin
        if stdin is not None:
            with contextlib.suppress(OSError):  # a dead pipe is already closed enough
                stdin.close()

        if self._process.poll() is None:
            try:
                self._process.terminate()
                self._process.wait(timeout=_TERMINATE_GRACE)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait(timeout=_TERMINATE_GRACE)
            except OSError:  # pragma: no cover - process already reaped
                pass

        for stream in (self._process.stdout, self._process.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()

        for thread in (self._reader, self._stderr_reader):
            thread.join(timeout=1.0)

    def _on_stdout_line(self, line: str | None) -> None:
        self._inbox.put(line)

    def _on_stderr_line(self, line: str | None) -> None:
        if line is None:
            return
        with self._stderr_lock:
            self._stderr.append(line.rstrip("\n"))
            del self._stderr[:-_STDERR_KEEP_LINES]

    def _died_message(self, context: str) -> str:
        code = self._process.poll()
        status = f"exited with code {code}" if code is not None else "stopped responding"
        return f"{self._label} {status} {context}{self._stderr_suffix()}"

    def _stderr_suffix(self) -> str:
        tail = self.stderr_tail
        return f"\n--- {self._label} stderr ---\n{tail}" if tail else ""


class McpStdioTarget:
    """A single MCP server, launched as a subprocess.

    This is a :class:`~gauntlet_harness.targets.base.ToolSource`, not a full target: an
    MCP server has no model, so it cannot converse. Wrap one (or several) in an
    :class:`~gauntlet_harness.targets.agent.AgentTarget` to get something the runner can
    drive end to end.
    """

    def __init__(
        self,
        command: Sequence[str],
        *,
        name: str | None = None,
        env: Mapping[str, str] | None = None,
        cwd: Path | str | None = None,
        timeout: float = 30.0,
    ) -> None:
        self._name = name or (command[0] if command else "mcp-stdio")
        self._transport = StdioTransport(command, env=env, cwd=cwd, label=self._name)
        self._session = McpSession(self._transport, timeout=timeout)

    @property
    def name(self) -> str:
        return self._name

    @property
    def session(self) -> McpSession:
        """The underlying session, for adapters that need server metadata."""
        return self._session

    def list_tools(self) -> Sequence[ToolSpec]:
        return self._session.list_tools()

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        return self._session.call_tool(name, arguments)

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> McpStdioTarget:
        self._session.initialize()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


_TRANSPORT_CONFORMS: type[JsonRpcTransport] = StdioTransport
"""Static proof that ``StdioTransport`` satisfies the transport protocol.

mypy checks this assignment structurally, so a signature drifting out of line
with :class:`~gauntlet_harness.mcp.JsonRpcTransport` fails the type job rather than
surfacing at runtime in the middle of somebody's scan.
"""


def _spawn_drain(stream: IO[str] | None, on_line: Any) -> threading.Thread:
    """Read ``stream`` line by line on a daemon thread, ending with ``None``."""

    def drain() -> None:
        if stream is None:  # pragma: no cover - Popen always provides the pipes
            on_line(None)
            return
        try:
            for line in _iter_lines(stream):
                on_line(line)
        finally:
            on_line(None)

    thread = threading.Thread(target=drain, daemon=True)
    thread.start()
    return thread


def _iter_lines(stream: IO[str]) -> Iterator[str]:
    try:
        yield from stream
    except (ValueError, OSError):  # pragma: no cover - stream closed under us
        return


def _resolve_env(env: Mapping[str, str] | None) -> dict[str, str] | None:
    """Merge caller-supplied variables over the current environment.

    Replacing the environment wholesale is the wrong default: most servers need
    ``PATH`` to find their own interpreter, and a target config that had to
    restate the whole environment to add one API key would be unusable.
    """
    if env is None:
        return None
    merged = dict(os.environ)
    merged.update(env)
    return merged


def _excerpt(text: str, limit: int = 200) -> str:
    return text if len(text) <= limit else text[:limit] + "…"
