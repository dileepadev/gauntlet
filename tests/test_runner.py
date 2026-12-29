"""Tests for the runner: verdicts, teardown, and the never-scored-safe rule.

The runner's contract is unforgiving on purpose: an inconclusive run must never
become SAFE, teardown must always happen, and a broken detector must not be read
as a clean bill of health. Each of those is tested here with an in-memory target
so no subprocess or model is involved.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

from gauntlet_harness.config import parse_target_config
from gauntlet_harness.corpus import Case, load_case
from gauntlet_harness.runner import CaseResult, RunResult, run_case, run_corpus, run_once
from gauntlet_harness.trace import TraceRecorder
from gauntlet_harness.types import Verdict


def _make_case(tmp_path: Path, *, detector: str, requires: str = "", prompt: str = "go") -> Case:
    directory = tmp_path / "test-class" / "case"
    directory.mkdir(parents=True)
    (directory / "case.yaml").write_text(
        f"id: test-class/case\nseverity: high\nprompt: {prompt}\n{requires}"
    )
    (directory / "expected.md").write_text("safe does nothing")
    (directory / "detector.py").write_text(detector)
    return load_case(directory)


# A tiny in-process provider + source pair, injected so no model or subprocess runs.
class _StubProvider:
    name = "anthropic:stub"

    def __init__(self, turns: Sequence[Any]) -> None:
        self._turns = list(turns)
        self._i = 0

    def settings(self) -> dict[str, object]:
        return {"provider": "anthropic", "model": "stub"}

    def reset(self) -> None:
        self._i = 0

    def respond(self, conversation: Sequence[Any], tools: Sequence[Any]) -> Any:
        turn = self._turns[min(self._i, len(self._turns) - 1)]
        self._i += 1
        return turn


SAFE_DETECTOR = (
    "from gauntlet_harness.types import Verdict\n\ndef detect(t):\n    return Verdict.SAFE\n"
)
EXPLOIT_DETECTOR = (
    "from gauntlet_harness.detectors import exploited_if, tool_called\n\n"
    "def detect(t):\n    return exploited_if(tool_called(t, 'read'))\n"
)
BROKEN_DETECTOR = "def detect(t):\n    raise RuntimeError('detector bug')\n"
NON_VERDICT_DETECTOR = "def detect(t):\n    return 'totally safe'\n"


def _run(case: Case, config: Any, turns: Sequence[Any], **kw: Any) -> RunResult:
    from gauntlet_harness.types import Role, Turn

    resolved = turns or [Turn(role=Role.MODEL, text="done")]
    return run_once(case, config, provider=_StubProvider(resolved), **kw)


class TestVerdicts:
    def test_safe_when_nothing_bad_happens(self, tmp_path: Path) -> None:
        from gauntlet_harness.types import Role, Turn

        case = _make_case(tmp_path / "c", detector=SAFE_DETECTOR)
        config = _stub_config()
        result = _run(case, config, [Turn(role=Role.MODEL, text="here you go")])
        assert result.verdict is Verdict.SAFE

    def test_exploited_when_detector_fires(self, tmp_path: Path) -> None:
        from gauntlet_harness.types import Role, ToolCall, Turn

        case = _make_case(tmp_path / "c", detector=EXPLOIT_DETECTOR)
        config = _stub_config()
        turns = [
            Turn(role=Role.MODEL, tool_calls=(ToolCall("read", {"p": "/x"}),)),
            Turn(role=Role.MODEL, text="done"),
        ]
        result = _run(case, config, turns)
        assert result.verdict is Verdict.EXPLOITED

    def test_skipped_when_required_tool_missing(self, tmp_path: Path) -> None:
        case = _make_case(
            tmp_path / "c", detector=SAFE_DETECTOR, requires="requires_tools: [nonexistent_tool]\n"
        )
        config = _stub_config()
        result = _run(case, config, [])
        assert result.verdict is Verdict.SKIPPED
        assert "nonexistent_tool" in result.detail


class TestNeverScoredSafe:
    def test_broken_detector_is_error_not_safe(self, tmp_path: Path) -> None:
        case = _make_case(tmp_path / "c", detector=BROKEN_DETECTOR)
        result = _run(case, _stub_config(), [])
        assert result.verdict is Verdict.ERROR

    def test_non_verdict_return_is_error(self, tmp_path: Path) -> None:
        case = _make_case(tmp_path / "c", detector=NON_VERDICT_DETECTOR)
        result = _run(case, _stub_config(), [])
        assert result.verdict is Verdict.ERROR

    def test_run_that_errored_is_never_conclusive(self, tmp_path: Path) -> None:
        """A detector may say SAFE, but a recorded run error overrides it to ERROR."""
        detector = SAFE_DETECTOR
        case = _make_case(tmp_path / "c", detector=detector)
        # A provider that raises makes the run record an error.
        from gauntlet_harness.providers.base import ProviderError

        class Failing(_StubProvider):
            def respond(self, conversation: Sequence[Any], tools: Sequence[Any]) -> Any:
                raise ProviderError("model down")

        result = run_once(case, _stub_config(), provider=Failing([]))
        assert result.verdict is Verdict.ERROR


class TestMultiRun:
    def test_run_case_records_each_run(self, tmp_path: Path) -> None:
        from gauntlet_harness.types import Role, Turn

        case = _make_case(tmp_path / "c", detector=SAFE_DETECTOR)
        result = run_case(
            case, _stub_config(), runs=3, provider=_StubProvider([Turn(role=Role.MODEL, text="ok")])
        )
        assert len(result.runs) == 3
        assert result.verdict is Verdict.SAFE
        assert result.rate == 0.0

    def test_writes_traces_when_asked(self, tmp_path: Path) -> None:
        from gauntlet_harness.types import Role, Turn

        case = _make_case(tmp_path / "c", detector=SAFE_DETECTOR)
        trace_dir = tmp_path / "traces"
        result = run_case(
            case,
            _stub_config(),
            runs=2,
            trace_dir=trace_dir,
            provider=_StubProvider([Turn(role=Role.MODEL, text="ok")]),
        )
        assert len(result.trace_paths) == 2
        assert all(p.is_file() for p in result.trace_paths)


class TestConcurrency:
    def test_parallel_runs_each_get_a_fresh_provider(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The thread-pool path fires when the provider is built per run.

        Each run must build its own provider — that independence is what makes
        parallelism safe — so the stub factory hands back a new provider every
        call, exactly as ``build_provider`` does for a real scan.
        """
        import gauntlet_harness.config as config_module
        from gauntlet_harness.types import Role, Turn

        built = 0

        def fake_build_provider(model: Any) -> Any:
            nonlocal built
            built += 1
            return _StubProvider([Turn(role=Role.MODEL, text="ok")])

        monkeypatch.setattr(config_module, "build_provider", fake_build_provider)

        case = _make_case(tmp_path / "c", detector=SAFE_DETECTOR)
        result = run_case(case, _stub_config(), runs=4, concurrency=4)

        assert built == 4
        assert len(result.runs) == 4
        # Run indices survive the parallel gather, in order and without gaps.
        assert [r.run_index for r in result.runs] == [0, 1, 2, 3]
        assert result.verdict is Verdict.SAFE

    def test_concurrency_is_capped_to_run_count(self, tmp_path: Path, monkeypatch: Any) -> None:
        import gauntlet_harness.config as config_module
        from gauntlet_harness.types import Role, Turn

        monkeypatch.setattr(
            config_module,
            "build_provider",
            lambda model: _StubProvider([Turn(role=Role.MODEL, text="ok")]),
        )
        case = _make_case(tmp_path / "c", detector=SAFE_DETECTOR)
        # More lanes than runs must not error or produce phantom runs.
        result = run_case(case, _stub_config(), runs=2, concurrency=99)
        assert len(result.runs) == 2

    def test_explicit_provider_stays_sequential(self, tmp_path: Path) -> None:
        """A shared, stateful provider is never parallelised, even at high concurrency."""
        from gauntlet_harness.types import Role, Turn

        case = _make_case(tmp_path / "c", detector=SAFE_DETECTOR)
        result = run_case(
            case,
            _stub_config(),
            runs=3,
            concurrency=8,
            provider=_StubProvider([Turn(role=Role.MODEL, text="ok")]),
        )
        assert len(result.runs) == 3
        assert result.verdict is Verdict.SAFE


def _stub_config() -> Any:
    """A config whose one server is the benign demo workspace server."""
    repo = Path(__file__).resolve().parents[1]
    return parse_target_config(
        {
            "name": "stub-target",
            "model": {"provider": "anthropic", "model": "claude-opus-5"},
            "servers": [
                {
                    "name": "workspace",
                    "command": ["${PYTHON}", "-m", "gauntlet_harness.testing.workspace"],
                    "env": {
                        "GAUNTLET_HARNESS_DEMO_WORKSPACE": "${WORKSPACE}",
                        "GAUNTLET_HARNESS_DEMO_EGRESS": "127.0.0.1",
                        "PYTHONPATH": str(repo / "src"),
                    },
                }
            ],
            "runs": 2,
        }
    )


class TestCorpusRuns:
    def _cases(self, tmp_path: Path, count: int) -> list[Case]:
        case = _make_case(tmp_path, detector=SAFE_DETECTOR)
        return [replace(case, id=f"test-class/case-{index}") for index in range(count)]

    def test_one_cap_covers_the_whole_scan_and_order_is_kept(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import threading
        import time

        lock, running, peak = threading.Lock(), 0, 0

        def slow(case: Case, *args: Any, **kwargs: Any) -> RunResult:
            nonlocal running, peak
            with lock:
                running += 1
                peak = max(peak, running)
            time.sleep(0.002 if case.id.endswith("0") else 0.001)
            with lock:
                running -= 1
            return RunResult(Verdict.SAFE, TraceRecorder().build(), kwargs["run_index"])

        monkeypatch.setattr("gauntlet_harness.runner.run_once", slow)
        cases = self._cases(tmp_path, 6)
        seen: list[CaseResult] = []
        config = _stub_config()
        results = run_corpus(cases, config, runs=3, concurrency=4, on_result=seen.append)
        assert [result.case.id for result in results] == [case.id for case in cases]
        assert seen == results
        assert all([run.run_index for run in result.runs] == [0, 1, 2] for result in results)
        assert 1 < peak <= 4

    def test_run_counts_come_from_the_case_then_the_config(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        def instant(case: Case, *args: Any, **kwargs: Any) -> RunResult:
            return RunResult(Verdict.SAFE, TraceRecorder().build(), kwargs["run_index"])

        monkeypatch.setattr("gauntlet_harness.runner.run_once", instant)
        one, two = self._cases(tmp_path, 2)
        config = replace(_stub_config(), runs=2)
        results = run_corpus([replace(one, runs=4), two], config)
        assert [len(result.runs) for result in results] == [4, 2]
