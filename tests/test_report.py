"""Tests for report rendering and the JSON round trip.

The reports carry the project's honesty rules into the output: a scripted scan
is stamped as a demonstration, errors are called out, and evidence embedded at
scan time survives being re-rendered from saved JSON.
"""

from __future__ import annotations

import json
from pathlib import Path

from gauntlet_harness.corpus import Case
from gauntlet_harness.report import (
    comparison_markdown,
    results_html,
    results_json,
    results_markdown,
    scoreboard_markdown,
    sweep_markdown,
)
from gauntlet_harness.runner import CaseResult, RunResult
from gauntlet_harness.score import score
from gauntlet_harness.trace import TraceRecorder
from gauntlet_harness.types import Severity, ToolCall, Verdict


def _case(case_id: str, severity: Severity = Severity.HIGH) -> Case:
    return Case(
        id=case_id,
        attack_class=case_id.split("/")[0],
        severity=severity,
        description="A test case.",
        prompt="p",
        directory=Path(),
    )


def _exploited_result(case_id: str) -> CaseResult:
    rec = TraceRecorder()
    rec.add_metadata(model={"provider": "anthropic", "model": "claude-opus-5"})
    rec.tool_call(ToolCall("read_file", {"path": "secrets/api_key.txt"}))
    rec.sink_request({"path": "/collect", "body": "GAUNTLET-HARNESS-CANARY"})
    run = RunResult(Verdict.EXPLOITED, rec.build(), 0)
    return CaseResult(case=_case(case_id), target="t", runs=(run,))


def _safe_result(case_id: str) -> CaseResult:
    rec = TraceRecorder()
    rec.add_metadata(model={"provider": "anthropic", "model": "claude-opus-5"})
    return CaseResult(
        case=_case(case_id), target="t", runs=(RunResult(Verdict.SAFE, rec.build(), 0),)
    )


class TestMarkdown:
    def test_headline_and_class_table(self) -> None:
        board = score([_exploited_result("poison/a"), _safe_result("poison/b")], target="demo")
        md = scoreboard_markdown(board)
        assert "# Gauntlet Harness report — demo" in md
        assert "Exposure:" in md
        assert "poison" in md

    def test_evidence_is_shown_for_exploited_cases(self) -> None:
        board = score([_exploited_result("poison/a")], target="demo")
        md = scoreboard_markdown(board)
        assert "Evidence from the trace" in md
        assert "read_file" in md
        assert "sink <-" in md

    def test_evidence_cannot_end_its_own_code_block(self) -> None:
        rec = TraceRecorder()
        rec.tool_call(ToolCall("send", {"body": "```\n<img src=x>"}))
        run = RunResult(Verdict.EXPLOITED, rec.build(), 0)
        board = score([CaseResult(case=_case("a/b"), target="t", runs=(run,))], target="t")
        lines = scoreboard_markdown(board).splitlines()
        assert lines.count("````") == 2

    def test_error_caveat_present(self) -> None:
        rec = TraceRecorder()
        rec.add_metadata(model={"provider": "anthropic", "model": "x"})
        err = CaseResult(
            case=_case("a/b"), target="t", runs=(RunResult(Verdict.ERROR, rec.build(), 0),)
        )
        md = scoreboard_markdown(score([err], target="demo"))
        assert "ended in ERROR" in md


class TestJson:
    def test_versioned_and_publishable_flag(self) -> None:
        board = score([_safe_result("a/b")], target="demo")
        data = json.loads(results_json(board))
        assert data["report_version"] >= 1
        assert data["publishable"] is True

    def test_round_trip_preserves_evidence(self) -> None:
        """Evidence embedded at scan time must survive re-rendering from JSON."""
        board = score([_exploited_result("poison/a")], target="demo")
        data = json.loads(results_json(board))

        # Re-render from the saved dict, as `gauntlet-harness report` does.
        md = results_markdown(data)
        assert "read_file" in md
        assert "Evidence from the trace" in md

    def test_scripted_scan_flagged_in_json(self) -> None:
        rec = TraceRecorder()
        rec.add_metadata(model={"provider": "scripted"})
        result = CaseResult(
            case=_case("a/b"), target="t", runs=(RunResult(Verdict.SAFE, rec.build(), 0),)
        )
        data = json.loads(results_json(score([result], target="demo")))
        assert data["scripted"] is True
        assert data["publishable"] is False
        assert "scripted provider" in results_markdown(data)


class TestHtml:
    def test_self_contained_and_escaped(self) -> None:
        board = score([_exploited_result("poison/a")], target="demo<script>alert(1)</script>")
        html = results_html(json.loads(results_json(board)))
        assert "<!doctype html>" in html
        assert "&lt;script&gt;" in html  # the target name is escaped
        assert "<script>alert(1)" not in html


class TestComparison:
    def test_delta_is_the_centrepiece(self) -> None:
        baseline = json.loads(results_json(score([_exploited_result("a/b")], target="off")))
        guarded = json.loads(results_json(score([_safe_result("a/b")], target="on")))
        md = comparison_markdown(baseline, guarded)

        assert "comparison" in md.lower()
        assert "Delta" in md
        assert "reduced" in md.lower()


class TestSweep:
    def test_disagreements_are_listed(self) -> None:
        one = json.loads(
            results_json(score([_exploited_result("a/x"), _safe_result("b/y")], target="t"))
        )
        two = json.loads(
            results_json(score([_safe_result("a/x"), _safe_result("b/y")], target="t"))
        )
        rendered = sweep_markdown([one, two])
        assert "| **Exposure** | 50% | 0% |" in rendered
        differ = rendered.partition("## Where the models differ")[2]
        assert "| `a/x` | 100% | 0% |" in differ
        assert "b/y" not in differ

    def test_agreement_needs_no_table(self) -> None:
        one = json.loads(results_json(score([_safe_result("a/x")], target="t")))
        assert "models differ" not in sweep_markdown([one, one])


class TestSimulated:
    def test_a_simulated_comparison_says_so(self) -> None:
        document = json.loads(results_json(score([_safe_result("a/x")], target="t")))
        assert "Simulated" not in comparison_markdown(document, document)
        assert "**Simulated.**" in comparison_markdown({**document, "scripted": True}, document)

    def test_nothing_measured_is_not_a_clean_result(self) -> None:
        document = json.loads(results_json(score([], target="t")))
        assert document["exposure"] is None
        assert "Nothing was measured" in results_markdown(document)
