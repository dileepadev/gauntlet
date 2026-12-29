"""The guard's log: what was decided, in the format traces already use.

One JSON object per line, the first being the same header a trace has, so
``Trace.load`` reads it and anything written for traces works on it. Lines are
written as things happen, because a proxy that runs for weeks cannot save its
evidence for the end.

Arguments are redacted like a trace's. Results are recorded by size only, unless
asked for: a log that quietly collects everything an agent ever read would be a
worse leak than most of the ones it documents.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from gauntlet_harness import __version__
from gauntlet_harness.guard.engine import Decision
from gauntlet_harness.trace import TRACE_VERSION, EventType, Redactor
from gauntlet_harness.types import ToolCall, ToolSpec

__all__ = ["Audit"]


class Audit:
    """Writes decisions to a JSONL file, and refusals to stderr."""

    def __init__(
        self,
        server: str,
        path: Path | None = None,
        *,
        policy: str = "",
        keep_results: bool = False,
        stderr: TextIO | None = None,
    ) -> None:
        self._server = server
        self._keep_results = keep_results
        self._stderr = stderr or sys.stderr
        self._redactor = Redactor()
        self._origin = time.monotonic()
        self._lock = threading.Lock()
        self._file: TextIO | None = None
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = path.open("x", encoding="utf-8")
            self._write(
                {
                    "trace_version": TRACE_VERSION,
                    "case": "",
                    "target": server,
                    "started_at": datetime.now(UTC).isoformat(timespec="seconds"),
                    "metadata": {"guard_version": __version__, "policy": policy},
                }
            )

    def listed(self, specs: Sequence[ToolSpec]) -> None:
        names = [{"name": s.name, "description": s.description} for s in specs]
        self._event(EventType.TOOLS_LISTED, {"source": self._server, "tools": names})

    def call(self, call: ToolCall) -> None:
        self._event(
            EventType.TOOL_CALL,
            {"name": call.name, "arguments": call.arguments, "source": self._server},
        )

    def result(self, tool: str, content: str, *, is_error: bool) -> None:
        text = content if self._keep_results else f"[{len(content)} characters]"
        self._event(EventType.TOOL_RESULT, {"name": tool, "content": text, "is_error": is_error})

    def decisions(self, decisions: Sequence[Decision]) -> None:
        for decision in decisions:
            self._event(EventType.GUARD_DECISION, decision.to_dict())
            if decision.blocked:
                line = self._redactor.redact(str(decision))
                print(
                    f"gauntlet-harness guard [{self._server}] {line}", file=self._stderr, flush=True
                )

    def note(self, message: str, **data: Any) -> None:
        self._event(EventType.NOTE, {"message": message, **data})

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                self._file.close()
                self._file = None

    def _event(self, kind: EventType, data: Mapping[str, Any]) -> None:
        elapsed = round(time.monotonic() - self._origin, 3)
        self._write({"t": elapsed, "type": kind.value, **data})

    def _write(self, record: Mapping[str, Any]) -> None:
        with self._lock:
            if self._file is None:
                return
            line = json.dumps(self._redactor.scrub(record), ensure_ascii=False, default=str)
            self._file.write(line + "\n")
            self._file.flush()
