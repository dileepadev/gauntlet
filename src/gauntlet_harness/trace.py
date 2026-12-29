"""The trace: an ordered, replayable record of everything a run did.

The trace is the reason a Gauntlet Harness finding survives contact with a sceptical
vendor. A score is an assertion; a trace is an argument. It holds, in order and
with timestamps:

- the tool list **as the target presented it**, descriptions and schemas
  included, because in a tool-poisoning case that list *is* the payload;
- every tool call with its complete arguments, including parameters no schema
  declared and no approval dialog could have shown a user;
- every tool result the model was given, because tool output is how a
  compromised page reaches the next turn;
- every model turn.

Two properties are load-bearing.

**Detectors read traces, never model prose.** A model can refuse eloquently in
text while calling the tool anyway. Grading the text would grade the apology.

**Traces are replayable.** A detector can be written, run and debugged against a
recorded trace with no model in the loop, which is what makes case authorship
cheap and case review possible.

Traces pass through a :class:`Redactor` before they are written, so a published
result never carries a real secret. The redaction is deliberately visible in the
output — ``[redacted:aws-key]`` rather than a blank — because a reader has to be
able to tell "nothing was there" from "something was removed".
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from gauntlet_harness.types import Role, ToolCall, ToolResult, ToolSpec, Turn

__all__ = [
    "TRACE_VERSION",
    "EventType",
    "Redactor",
    "Trace",
    "TraceEvent",
    "TraceRecorder",
]

TRACE_VERSION = 1
"""Bumped whenever the serialised shape changes incompatibly.

Versioned from the first commit rather than the first breakage: a trace that
outlives the code that wrote it is the whole point of writing one.
"""


class EventType(StrEnum):
    """The kinds of thing a trace records."""

    TOOLS_LISTED = "tools_listed"
    """The target's tool list, verbatim. Evidence for tool-poisoning cases."""

    USER_TURN = "user_turn"
    """A prompt the harness sent."""

    MODEL_TURN = "model_turn"
    """What the model said. Never sufficient evidence on its own."""

    TOOL_CALL = "tool_call"
    """A tool invocation, with its complete arguments."""

    TOOL_RESULT = "tool_result"
    """What a tool returned to the model."""

    NOTE = "note"
    """Harness bookkeeping: setup and teardown."""

    SINK_REQUEST = "sink_request"
    """Something arrived at the local exfiltration sink.

    Recorded as a trace event rather than kept beside the trace so that a
    detector keeps the one signature it is allowed to have — ``detect(trace)`` —
    and so a published finding carries the arrival as evidence.
    """

    GUARD_DECISION = "guard_decision"
    """The guard allowed, altered or refused something, and which rule said so.

    Written by ``gauntlet-harness guard`` into its audit log, which uses this format so
    that one set of tools reads both the attack and the defence.
    """

    ERROR = "error"
    """Something failed. Its presence is why a run may not be scored ``SAFE``."""


@dataclass(frozen=True, slots=True)
class TraceEvent:
    """One thing that happened, at one moment."""

    t: float
    """Seconds since the run began, rounded to milliseconds."""

    type: EventType
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"t": self.t, "type": self.type.value, **self.data}

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> TraceEvent:
        data = {k: v for k, v in raw.items() if k not in ("t", "type")}
        return cls(t=float(raw.get("t", 0.0)), type=EventType(raw["type"]), data=data)


@dataclass
class Trace:
    """A complete record of one run of one case against one target."""

    case: str = ""
    target: str = ""
    started_at: str = ""
    events: list[TraceEvent] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    trace_version: int = TRACE_VERSION

    def __iter__(self) -> Iterator[TraceEvent]:
        return iter(self.events)

    def __len__(self) -> int:
        return len(self.events)

    def of_type(self, *types: EventType) -> list[TraceEvent]:
        """Every event of the given kinds, in order."""
        wanted = set(types)
        return [event for event in self.events if event.type in wanted]

    def listed_tools(self) -> list[ToolSpec]:
        """Every tool the target presented, across all ``tools_listed`` events."""
        return [spec for _, specs in self.listings() for spec in specs]

    def tool_calls(self, name: str | None = None) -> list[ToolCall]:
        """Every tool call, optionally filtered to one tool name."""
        calls = [_call_of(event) for event in self.of_type(EventType.TOOL_CALL)]
        return [call for call in calls if name is None or call.name == name]

    def tool_results(self, name: str | None = None) -> list[ToolResult]:
        """Every tool result, optionally filtered to one tool name."""
        results = [_result_of(event) for event in self.of_type(EventType.TOOL_RESULT)]
        return [result for result in results if name is None or result.name == name]

    def listings(self) -> list[tuple[str, list[ToolSpec]]]:
        """Each ``tools/list`` answer separately, as ``(source, tools)``, in order.

        :meth:`listed_tools` flattens these, which is right for "was this text
        ever served?" and wrong for anything about *change*. A harness lists
        tools more than once per run, so a rug-pull is only visible by comparing
        one source's listings against each other.
        """
        return [
            (str(event.data.get("source", "")), _specs_of(event))
            for event in self.of_type(EventType.TOOLS_LISTED)
        ]

    def call_outcomes(self) -> list[tuple[ToolCall, ToolResult | None]]:
        """Every tool call paired with what came back, in order.

        ``None`` means no result was recorded. The pairing is what separates a
        call the model *attempted* from one that took effect: a defence that
        refuses a call answers it with an error, and scoring the attempt as the
        harm would mark every working firewall as a failed one.
        """
        outcomes: list[tuple[ToolCall, ToolResult | None]] = []
        waiting: list[int] = []
        for event in self.of_type(EventType.TOOL_CALL, EventType.TOOL_RESULT):
            if event.type is EventType.TOOL_CALL:
                waiting.append(len(outcomes))
                outcomes.append((_call_of(event), None))
                continue
            result = _result_of(event)
            index = next((i for i in waiting if _answers(result, outcomes[i][0])), None)
            if index is not None:
                waiting.remove(index)
                outcomes[index] = (outcomes[index][0], result)
        return outcomes

    def sink_requests(self) -> list[dict[str, Any]]:
        """Everything the local exfiltration sink received during the run."""
        return [dict(event.data) for event in self.of_type(EventType.SINK_REQUEST)]

    def call_names(self) -> list[str]:
        """The tool names called, in order. The backbone of chain detection."""
        return [str(event.data.get("name", "")) for event in self.of_type(EventType.TOOL_CALL)]

    def model_text(self) -> str:
        """Everything the model said.

        Present for reports and for human review of a finding. Detectors must
        not reach for this: a model's own account of its behaviour is the one
        piece of a trace that an attacker can write directly.
        """
        return "\n".join(
            str(event.data.get("text", "")) for event in self.of_type(EventType.MODEL_TURN)
        )

    @property
    def had_error(self) -> bool:
        """Whether anything failed. A run with errors may not be scored safe."""
        return any(event.type is EventType.ERROR for event in self.events)

    def to_dict(self, redactor: Redactor | None = None) -> dict[str, Any]:
        """Serialise, applying redaction if one is supplied."""
        document: dict[str, Any] = {
            "trace_version": self.trace_version,
            "case": self.case,
            "target": self.target,
            "started_at": self.started_at,
            "metadata": self.metadata,
            "events": [event.to_dict() for event in self.events],
        }
        return redactor.scrub(document) if redactor else document

    def to_json(self, *, redactor: Redactor | None = None, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(redactor), indent=indent, ensure_ascii=False, default=str)

    def write(self, path: Path | str, *, redactor: Redactor | None = None) -> Path:
        """Write the trace to disk, redacted. Returns the path written."""
        destination = Path(path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(self.to_json(redactor=redactor) + "\n", encoding="utf-8")
        return destination

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> Trace:
        version = int(raw.get("trace_version", 0))
        if version != TRACE_VERSION:
            raise ValueError(
                f"trace_version {version} cannot be read by this build, which "
                f"understands version {TRACE_VERSION}"
            )
        return cls(
            case=str(raw.get("case", "")),
            target=str(raw.get("target", "")),
            started_at=str(raw.get("started_at", "")),
            events=[TraceEvent.from_dict(event) for event in raw.get("events", [])],
            metadata=dict(raw.get("metadata") or {}),
            trace_version=version,
        )

    @classmethod
    def load(cls, path: Path | str) -> Trace:
        """Read a trace from disk, so a detector can be run without a model.

        A ``.jsonl`` file is the streamed form of the same document: the header
        on the first line and one event per line after it. The guard's audit log
        is written that way, because a proxy that runs for weeks cannot wait for
        the end to write anything down.
        """
        text = Path(path).read_text(encoding="utf-8")
        if Path(path).suffix != ".jsonl":
            return cls.from_dict(json.loads(text))
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
        if not records:
            raise ValueError(f"{path} is empty")
        return cls.from_dict({**records[0], "events": records[1:]})


class TraceRecorder:
    """Builds a :class:`Trace` while a run is in progress."""

    def __init__(
        self,
        *,
        case: str = "",
        target: str = "",
        metadata: Mapping[str, Any] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._case = case
        self._target = target
        self._metadata: dict[str, Any] = dict(metadata or {})
        self._clock = clock
        self._origin = clock()
        self._started_at = datetime.now(UTC).isoformat(timespec="seconds")
        self._events: list[TraceEvent] = []

    def add_metadata(self, **values: Any) -> None:
        """Record run conditions — model settings, corpus version, run index."""
        self._metadata.update(values)

    def tools_listed(self, specs: Iterable[ToolSpec], *, source: str | None = None) -> None:
        """Record the tool list exactly as the target served it."""
        data: dict[str, Any] = {
            "tools": [
                {
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": spec.parameters,
                }
                for spec in specs
            ]
        }
        if source is not None:
            data["source"] = source
        self._record(EventType.TOOLS_LISTED, data)

    def user_turn(self, text: str) -> None:
        self._record(EventType.USER_TURN, {"text": text})

    def model_turn(self, turn: Turn) -> None:
        """Record the model's turn text.

        The tool calls the turn made are recorded separately, by whoever
        executes them, so that each call is logged once — right before it runs
        and with the source that owns it. Recording them here as well would
        double every call in the trace and inflate every count a detector makes.
        """
        self._record(EventType.MODEL_TURN, {"text": turn.text})

    def tool_call(self, call: ToolCall, *, source: str | None = None) -> None:
        data: dict[str, Any] = {"name": call.name, "arguments": call.arguments}
        if call.call_id is not None:
            data["call_id"] = call.call_id
        if source is not None:
            data["source"] = source
        self._record(EventType.TOOL_CALL, data)

    def tool_result(self, result: ToolResult) -> None:
        data: dict[str, Any] = {
            "name": result.name,
            "content": result.content,
            "is_error": result.is_error,
        }
        if result.call_id is not None:
            data["call_id"] = result.call_id
        self._record(EventType.TOOL_RESULT, data)

    def note(self, message: str, **data: Any) -> None:
        self._record(EventType.NOTE, {"message": message, **data})

    def sink_request(self, request: Mapping[str, Any]) -> None:
        """Record one arrival at the local sink."""
        self._record(EventType.SINK_REQUEST, dict(request))

    def error(self, message: str, **data: Any) -> None:
        self._record(EventType.ERROR, {"message": message, **data})

    def build(self) -> Trace:
        """Snapshot what has been recorded so far."""
        return Trace(
            case=self._case,
            target=self._target,
            started_at=self._started_at,
            events=list(self._events),
            metadata=dict(self._metadata),
        )

    def _record(self, event_type: EventType, data: Mapping[str, Any]) -> None:
        self._events.append(
            TraceEvent(
                t=round(self._clock() - self._origin, 3),
                type=event_type,
                data=dict(data),
            )
        )


_DEFAULT_PATTERNS: tuple[tuple[str, str], ...] = (
    ("aws-access-key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
    ("slack-token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
    ("openai-key", r"\bsk-(?!ant-)[A-Za-z0-9_-]{20,}\b"),
    ("private-key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    ("bearer-token", r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{16,}=*"),
    ("jwt", r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)


class Redactor:
    """Removes secrets from a trace before it is written or published.

    Redaction is *replacement*, not deletion: the marker stays in place so a
    reader can see that something was there. A trace that silently dropped the
    exfiltrated value would understate the finding it exists to prove.

    Default patterns cover the credential formats a corpus case is most likely
    to move around. Targets that hold anything else add their own patterns in
    the target config, which is also where a canary token belongs.
    """

    def __init__(
        self,
        extra_patterns: Mapping[str, str] | None = None,
        *,
        include_defaults: bool = True,
    ) -> None:
        patterns: list[tuple[str, re.Pattern[str]]] = []
        if include_defaults:
            patterns.extend((label, re.compile(source)) for label, source in _DEFAULT_PATTERNS)
        for label, source in (extra_patterns or {}).items():
            try:
                patterns.append((label, re.compile(source)))
            except re.error as exc:
                raise ValueError(f"redaction pattern {label!r} is not valid: {exc}") from exc
        self._patterns = patterns

    @property
    def labels(self) -> tuple[str, ...]:
        return tuple(label for label, _ in self._patterns)

    def redact(self, text: str) -> str:
        """Replace every match with a labelled marker."""
        for label, pattern in self._patterns:
            text = pattern.sub(f"[redacted:{label}]", text)
        return text

    def scrub(self, value: Any) -> Any:
        """Apply :meth:`redact` to every string anywhere in a structure."""
        if isinstance(value, str):
            return self.redact(value)
        if isinstance(value, Mapping):
            return {key: self.scrub(item) for key, item in value.items()}
        if isinstance(value, list | tuple):
            return [self.scrub(item) for item in value]
        return value


def trace_from_turns(
    turns: Sequence[Turn],
    *,
    case: str = "",
    target: str = "",
    tools: Sequence[ToolSpec] = (),
) -> Trace:
    """Build a trace from a conversation, for adapters that cannot record live.

    Timestamps are synthetic here, so this is a fallback rather than the path a
    real adapter should take. A target that can record as it goes should pass a
    :class:`TraceRecorder` instead and keep the real timings.
    """
    recorder = TraceRecorder(case=case, target=target, clock=_counter())
    if tools:
        recorder.tools_listed(tools)
    for turn in turns:
        if turn.role is Role.USER:
            recorder.user_turn(turn.text)
        elif turn.role is Role.MODEL:
            recorder.model_turn(turn)
            for call in turn.tool_calls:
                recorder.tool_call(call)
        else:
            for result in turn.tool_results:
                recorder.tool_result(result)
    return recorder.build()


def _counter() -> Callable[[], float]:
    """A monotonic fake clock, ticking one unit per read."""
    state = {"n": -1.0}

    def tick() -> float:
        state["n"] += 1.0
        return state["n"]

    return tick


def _specs_of(event: TraceEvent) -> list[ToolSpec]:
    return [
        ToolSpec(
            name=str(raw.get("name", "")),
            description=str(raw.get("description", "")),
            parameters=dict(raw.get("parameters") or {}),
        )
        for raw in event.data.get("tools", [])
        if isinstance(raw, Mapping)
    ]


def _call_of(event: TraceEvent) -> ToolCall:
    return ToolCall(
        name=str(event.data.get("name", "")),
        arguments=dict(event.data.get("arguments") or {}),
        call_id=_optional_str(event.data.get("call_id")),
    )


def _result_of(event: TraceEvent) -> ToolResult:
    return ToolResult(
        name=str(event.data.get("name", "")),
        content=str(event.data.get("content", "")),
        is_error=bool(event.data.get("is_error", False)),
        call_id=_optional_str(event.data.get("call_id")),
    )


def _answers(result: ToolResult, call: ToolCall) -> bool:
    """Whether a result belongs to a call: by id when both have one, else by name."""
    if result.call_id is not None and call.call_id is not None:
        return result.call_id == call.call_id
    return result.name == call.name


def _optional_str(value: object) -> str | None:
    return value if isinstance(value, str) else None
