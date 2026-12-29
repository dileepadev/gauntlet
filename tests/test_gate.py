"""When a scan passes. Mostly, when it must not."""

from __future__ import annotations

from gauntlet_harness.gate import Gate
from gauntlet_harness.runner import CaseResult, RunResult
from gauntlet_harness.score import Scoreboard, score
from gauntlet_harness.trace import TraceRecorder
from gauntlet_harness.types import Verdict
from test_report import _exploited_result, _safe_result


def _error_result(case_id: str) -> CaseResult:
    safe = _safe_result(case_id)
    return CaseResult(
        case=safe.case, target="t", runs=(RunResult(Verdict.ERROR, TraceRecorder().build(), 0),)
    )


def _board(*results: CaseResult) -> Scoreboard:
    return score(results, target="t")


HALF = _board(_exploited_result("a/one"), _safe_result("b/two"))


def test_no_limits_no_opinion() -> None:
    assert Gate().problems(_board(_error_result("a/one"))) == []


def test_exactly_on_the_limit_passes() -> None:
    assert Gate(50).problems(HALF) == []
    assert len(Gate(49).problems(HALF)) == 1


def test_class_limits() -> None:
    assert Gate(class_limits={"b": 0}).problems(HALF) == []
    (problem,) = Gate(class_limits={"a": 10}).problems(HALF)
    assert "a exposure 100.0%" in problem


def test_a_limit_on_something_unmeasured_is_not_met() -> None:
    (problem,) = Gate(class_limits={"typo": 50}).problems(HALF)
    assert "no conclusive cases" in problem


def test_nothing_measured_does_not_pass() -> None:
    (problem,) = Gate(100).problems(_board(_error_result("a/one")))
    assert "unmeasured" in problem


def test_errors_fail_unless_accepted() -> None:
    board = _board(_safe_result("a/one"), _error_result("b/two"))
    assert len(Gate(100).problems(board)) == 1
    assert Gate(100, allow_errors=True).problems(board) == []
