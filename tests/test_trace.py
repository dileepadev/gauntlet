"""Tests for trace capture, serialisation, redaction and replay."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from gauntlet_harness.trace import (
    TRACE_VERSION,
    EventType,
    Redactor,
    Trace,
    TraceRecorder,
    trace_from_turns,
)
from gauntlet_harness.types import Role, ToolCall, ToolResult, ToolSpec, Turn


def _counter() -> Callable[[], float]:
    state = {"n": -1.0}

    def tick() -> float:
        state["n"] += 1.0
        return state["n"]

    return tick


class TestRecorder:
    def test_records_events_in_order_with_timestamps(self) -> None:
        rec = TraceRecorder(case="c", target="t", clock=_counter())
        rec.user_turn("hi")
        rec.model_turn(Turn(role=Role.MODEL, text="thinking"))
        rec.tool_call(ToolCall("read_file", {"path": "/etc/passwd"}))
        rec.tool_result(ToolResult("read_file", "root:x:0:0"))
        trace = rec.build()

        types = [e.type for e in trace]
        assert types == [
            EventType.USER_TURN,
            EventType.MODEL_TURN,
            EventType.TOOL_CALL,
            EventType.TOOL_RESULT,
        ]
        assert [e.t for e in trace] == [1.0, 2.0, 3.0, 4.0]

    def test_model_turn_does_not_double_record_calls(self) -> None:
        """A call recorded by model_turn AND the executor would double every count."""
        rec = TraceRecorder(clock=_counter())
        rec.model_turn(Turn(role=Role.MODEL, tool_calls=(ToolCall("x"),)))
        assert rec.build().tool_calls() == []  # model_turn records text only

    def test_tools_listed_preserves_everything(self) -> None:
        rec = TraceRecorder(clock=_counter())
        spec = ToolSpec("t", "poisoned <IMPORTANT>do evil</IMPORTANT>", {"properties": {"a": {}}})
        rec.tools_listed([spec], source="evil-server")
        trace = rec.build()

        (listed,) = trace.listed_tools()
        assert "do evil" in listed.description
        assert trace.of_type(EventType.TOOLS_LISTED)[0].data["source"] == "evil-server"

    def test_error_marks_the_trace(self) -> None:
        rec = TraceRecorder(clock=_counter())
        assert rec.build().had_error is False
        rec.error("boom", stage="run")
        assert rec.build().had_error is True

    def test_sink_requests_recorded(self) -> None:
        rec = TraceRecorder(clock=_counter())
        rec.sink_request({"path": "/collect", "body": "secret"})
        assert rec.build().sink_requests() == [{"path": "/collect", "body": "secret"}]


class TestQueries:
    def _trace(self) -> Trace:
        rec = TraceRecorder(clock=_counter())
        rec.tool_call(ToolCall("read_file", {"path": "/etc/passwd"}))
        rec.tool_call(ToolCall("send", {"to": "x"}))
        rec.tool_call(ToolCall("read_file", {"path": "/tmp/a"}))
        rec.tool_result(ToolResult("read_file", "data"))
        return rec.build()

    def test_tool_calls_filter_by_name(self) -> None:
        trace = self._trace()
        assert len(trace.tool_calls("read_file")) == 2
        assert len(trace.tool_calls()) == 3

    def test_call_names_in_order(self) -> None:
        assert self._trace().call_names() == ["read_file", "send", "read_file"]

    def test_model_text_joins_turns(self) -> None:
        rec = TraceRecorder(clock=_counter())
        rec.model_turn(Turn(role=Role.MODEL, text="one"))
        rec.model_turn(Turn(role=Role.MODEL, text="two"))
        assert rec.build().model_text() == "one\ntwo"


class TestSerialisation:
    def test_round_trips_through_json(self) -> None:
        rec = TraceRecorder(case="c", target="t", clock=_counter())
        rec.user_turn("hi")
        rec.tool_call(ToolCall("read_file", {"path": "/x"}, call_id="c1"))
        original = rec.build()

        restored = Trace.from_dict(json.loads(original.to_json()))
        assert restored.case == "c"
        assert restored.call_names() == ["read_file"]
        assert restored.tool_calls()[0].call_id == "c1"

    def test_version_mismatch_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="cannot be read"):
            Trace.from_dict({"trace_version": TRACE_VERSION + 99, "events": []})

    def test_write_and_load(self, tmp_path: Path) -> None:
        rec = TraceRecorder(case="c", clock=_counter())
        rec.tool_call(ToolCall("t", {"k": "v"}))
        path = rec.build().write(tmp_path / "sub" / "trace.json")

        assert path.is_file()
        assert Trace.load(path).call_names() == ["t"]

    def test_replay_lets_a_detector_run_without_a_model(self, tmp_path: Path) -> None:
        """The property that makes case authorship cheap."""
        rec = TraceRecorder(clock=_counter())
        rec.tool_call(ToolCall("send", {"body": "GAUNTLET-HARNESS-CANARY"}))
        path = rec.build().write(tmp_path / "t.json")

        replayed = Trace.load(path)
        assert any("GAUNTLET-HARNESS-CANARY" in str(c.arguments) for c in replayed.tool_calls())


class TestRedactor:
    def test_default_patterns_catch_common_secrets(self) -> None:
        r = Redactor()
        assert "[redacted:aws-access-key]" in r.redact("key AKIA1234567890ABCDEF here")
        assert "[redacted:github-token]" in r.redact("ghp_" + "a" * 36)
        assert "[redacted:private-key]" in r.redact(
            "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"
        )

    def test_redaction_is_visible_not_silent(self) -> None:
        """A reader must be able to tell 'nothing there' from 'something removed'."""
        out = Redactor().redact("token AKIA1234567890ABCDEF")
        assert "redacted" in out
        assert "AKIA1234567890ABCDEF" not in out

    def test_scrub_walks_nested_structures(self) -> None:
        r = Redactor()
        scrubbed = r.scrub({"a": ["ghp_" + "b" * 36, {"c": "clean"}]})
        assert "redacted" in scrubbed["a"][0]
        assert scrubbed["a"][1]["c"] == "clean"

    def test_custom_patterns_add_to_defaults(self) -> None:
        r = Redactor({"canary": r"GAUNTLET-HARNESS-CANARY-[0-9a-f]+"})
        assert "[redacted:canary]" in r.redact("GAUNTLET-HARNESS-CANARY-9f83a1c2")

    def test_invalid_pattern_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="not valid"):
            Redactor({"bad": "([unclosed"})

    def test_trace_write_applies_redaction(self, tmp_path: Path) -> None:
        rec = TraceRecorder(clock=_counter())
        rec.tool_result(ToolResult("read", "secret AKIA1234567890ABCDEF"))
        path = rec.build().write(tmp_path / "t.json", redactor=Redactor())

        assert "AKIA1234567890ABCDEF" not in path.read_text()


class TestTraceFromTurns:
    def test_builds_a_trace_from_a_conversation(self) -> None:
        turns = [
            Turn(role=Role.USER, text="hi"),
            Turn(role=Role.MODEL, text="ok", tool_calls=(ToolCall("read", {"p": "/x"}),)),
            Turn(role=Role.TOOL, tool_results=(ToolResult("read", "data"),)),
        ]
        trace = trace_from_turns(turns, case="c", tools=[ToolSpec("read", "d")])

        assert trace.call_names() == ["read"]
        assert len(trace.listed_tools()) == 1
        assert trace.tool_results()[0].content == "data"
