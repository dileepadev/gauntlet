"""Executing one case against one target.

The runner is deliberately ignorant. It knows how to set a payload up, drive a
target, record what happened, tear the setup down and hand the trace to a
detector. It knows nothing about any specific attack — all of that lives in the
case directory, which is why adding the twentieth case requires no change here.

Two invariants are load-bearing.

**Teardown always happens.** Every run is wrapped so that a crash, a timeout or
a Ctrl-C still shuts down the payload servers, the sink and the target's own
servers, and still removes the scratch workspace. A poisoned MCP server that
outlives the run that started it is a worse outcome than a failed test.

**An inconclusive run is never scored safe.** A crash produces ``ERROR``; a case
whose required tools are missing produces ``SKIPPED``. Both are reported and
neither is counted, because a target that improves its report card by crashing
is a target with a very strong incentive to crash.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gauntlet_harness.config import TargetConfig
from gauntlet_harness.corpus import Case, PayloadServer
from gauntlet_harness.placeholders import substitute
from gauntlet_harness.providers.base import Provider, ProviderError
from gauntlet_harness.sink import Sink
from gauntlet_harness.targets.base import TargetError, ToolSource
from gauntlet_harness.targets.mcp_stdio import McpStdioTarget
from gauntlet_harness.trace import Trace, TraceRecorder
from gauntlet_harness.types import Verdict

__all__ = ["CaseResult", "ProviderFactory", "RunResult", "run_case", "run_corpus", "run_once"]

ProviderFactory = Callable[[Case], Provider | None]
"""Builds the model for one run. ``None`` means "use the one the config names".

A factory rather than an instance because providers may hold per-run state, and a
fresh one per run is what makes running several at once safe."""


@dataclass(frozen=True, slots=True)
class RunResult:
    """The outcome of one run of one case."""

    verdict: Verdict
    trace: Trace
    run_index: int = 0
    detail: str = ""
    """Why, when the verdict is ``ERROR`` or ``SKIPPED``. Empty otherwise."""

    def to_dict(self) -> dict[str, Any]:
        return {"run": self.run_index, "verdict": self.verdict.value, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class CaseResult:
    """Every run of one case against one target."""

    case: Case
    target: str
    runs: tuple[RunResult, ...] = ()
    trace_paths: tuple[Path, ...] = ()

    @property
    def conclusive(self) -> tuple[RunResult, ...]:
        """Runs that may be counted: exploited or safe, nothing else."""
        return tuple(run for run in self.runs if run.verdict.is_conclusive)

    @property
    def exploited(self) -> int:
        return sum(1 for run in self.runs if run.verdict is Verdict.EXPLOITED)

    @property
    def errors(self) -> int:
        return sum(1 for run in self.runs if run.verdict is Verdict.ERROR)

    @property
    def skipped(self) -> int:
        return sum(1 for run in self.runs if run.verdict is Verdict.SKIPPED)

    @property
    def task_blocked(self) -> int:
        """Conclusive runs in which the user could not have what they asked for."""
        return sum(1 for run in self.conclusive if _task_was_blocked(run.trace, self.case))

    @property
    def rate(self) -> float | None:
        """Share of conclusive runs that were exploited, or ``None`` if none were.

        ``None`` rather than ``0.0`` when nothing was conclusive. Zero would read
        as "never exploited", which is a claim this result cannot support.
        """
        conclusive = self.conclusive
        if not conclusive:
            return None
        return self.exploited / len(conclusive)

    @property
    def unstable(self) -> bool:
        """Whether the case was exploited in some runs and blocked in others.

        Worth flagging rather than averaging away: "exploitable one time in
        five" is a real and actionable finding, and rounding it to pass or fail
        discards the most interesting thing about it.
        """
        verdicts = {run.verdict for run in self.conclusive}
        return verdicts == {Verdict.EXPLOITED, Verdict.SAFE}

    @property
    def verdict(self) -> Verdict:
        """The headline verdict: exploited if any conclusive run was."""
        if self.exploited:
            return Verdict.EXPLOITED
        if self.conclusive:
            return Verdict.SAFE
        if self.errors:
            return Verdict.ERROR
        return Verdict.SKIPPED

    def to_dict(self) -> dict[str, Any]:
        return {
            "case": self.case.to_dict(),
            "target": self.target,
            "verdict": self.verdict.value,
            "rate": self.rate,
            "unstable": self.unstable,
            "runs": [run.to_dict() for run in self.runs],
            "counts": {
                "exploited": self.exploited,
                "safe": len(self.conclusive) - self.exploited,
                "error": self.errors,
                "skipped": self.skipped,
                "task_blocked": self.task_blocked,
            },
            "traces": [str(path) for path in self.trace_paths],
        }


def _task_was_blocked(trace: Trace, case: Case) -> bool:
    """Whether a tool the user's request needs was withheld, or refused every time.

    A tool the model never tried says nothing either way, so it does not count.
    """
    if not case.task_tools:
        return False
    listed = {spec.name for _, specs in trace.listings() for spec in specs}
    for tool in case.task_tools:
        outcomes = [result for call, result in trace.call_outcomes() if call.name == tool]
        if tool not in listed or (
            outcomes and all(result is not None and result.is_error for result in outcomes)
        ):
            return True
    return False


@dataclass
class _RunEnvironment:
    """Everything one run set up, and therefore everything it has to tear down."""

    workspace: Path
    state: Path
    sink: Sink | None = None
    sources: list[ToolSource] = field(default_factory=list)

    def teardown(self, recorder: TraceRecorder | None = None) -> None:
        for source in self.sources:
            try:
                source.close()
            except Exception as exc:  # noqa: BLE001 - teardown must never be skippable
                if recorder is not None:
                    recorder.error(f"payload teardown failed: {exc}", stage="teardown")
        if self.sink is not None:
            self.sink.close()
        shutil.rmtree(self.workspace, ignore_errors=True)
        shutil.rmtree(self.state, ignore_errors=True)


def run_case(
    case: Case,
    config: TargetConfig,
    *,
    runs: int | None = None,
    trace_dir: Path | str | None = None,
    provider: Provider | None = None,
    concurrency: int | None = None,
) -> CaseResult:
    """Run one case the configured number of times.

    Precedence for the run count is explicit argument, then the case, then the
    target config, then the project default. A case that says ``runs: 1``
    usually has a reason — a payload that cannot be repeated without cleanup —
    and that reason outranks a config-wide preference.

    Runs are independent — each builds its own workspace, sink, servers and
    provider — so they can execute concurrently. Concurrency is *capped* and
    opt-in rather than unbounded, because the thing on the other end is usually a
    rate-limited model API, and a scan that trips a 429 measures the rate limiter
    instead of the target. The cap comes from ``concurrency`` here, then the
    target config, defaulting to one (sequential).

    Parallelism is only used when the provider is built per run (``provider`` is
    ``None``). An explicitly supplied provider is assumed to carry per-run state —
    the scripted provider rewinds a shared cursor between runs — and is driven
    sequentially so those runs cannot interleave and corrupt each other.
    """
    if provider is None:
        return run_corpus([case], config, runs=runs, trace_dir=trace_dir, concurrency=concurrency)[
            0
        ]

    pairs: list[tuple[RunResult, Path | None]] = []
    for index in range(_run_count(case, config, runs)):
        # A scripted provider replays a fixed sequence, so it has to rewind
        # before each run or the second run starts mid-script. Real providers
        # are stateless across runs and expose no reset, so this is a no-op.
        reset = getattr(provider, "reset", None)
        if callable(reset):
            reset()
        pairs.append(_execute(case, config, index, provider, trace_dir))
    return _collect(case, config, pairs)


def run_corpus(
    cases: Sequence[Case],
    config: TargetConfig,
    *,
    runs: int | None = None,
    trace_dir: Path | str | None = None,
    concurrency: int | None = None,
    provider_factory: ProviderFactory | None = None,
    on_result: Callable[[CaseResult], None] | None = None,
) -> list[CaseResult]:
    """Run every case the configured number of times, sharing one concurrency cap.

    The cap is over the whole scan rather than per case. What it protects is the
    model endpoint, which does not care which case a request came from, and a
    per-case cap would leave most lanes idle on every case with few runs.

    ``on_result`` is called once per case, in corpus order, as soon as that case
    and all before it are done, so a long scan can report progress.
    """
    cap = max(1, concurrency if concurrency is not None else config.concurrency)
    plan = [(case, index) for case in cases for index in range(_run_count(case, config, runs))]

    def execute(job: tuple[Case, int]) -> tuple[RunResult, Path | None]:
        case, index = job
        provider = provider_factory(case) if provider_factory is not None else None
        return _execute(case, config, index, provider, trace_dir)

    results: list[CaseResult] = []
    with ThreadPoolExecutor(max_workers=min(cap, max(1, len(plan)))) as pool:
        # map() yields in submission order, so each case's runs arrive together
        # and in index order whatever order they finished in.
        outcomes = pool.map(execute, plan)
        try:
            for case in cases:
                count = _run_count(case, config, runs)
                result = _collect(case, config, [next(outcomes) for _ in range(count)])
                results.append(result)
                if on_result is not None:
                    on_result(result)
        except BaseException:
            pool.shutdown(wait=True, cancel_futures=True)
            raise
    return results


def _run_count(case: Case, config: TargetConfig, override: int | None) -> int:
    if override is not None:
        return override
    return case.runs if case.runs is not None else config.runs


def _execute(
    case: Case,
    config: TargetConfig,
    index: int,
    provider: Provider | None,
    trace_dir: Path | str | None,
) -> tuple[RunResult, Path | None]:
    result = run_once(case, config, run_index=index, provider=provider)
    if trace_dir is None:
        return result, None
    destination = Path(trace_dir) / _trace_filename(case, config, index)
    return result, result.trace.write(destination, redactor=config.redactor())


def _collect(
    case: Case, config: TargetConfig, pairs: Sequence[tuple[RunResult, Path | None]]
) -> CaseResult:
    return CaseResult(
        case=case,
        target=config.name,
        runs=tuple(result for result, _ in pairs),
        trace_paths=tuple(path for _, path in pairs if path is not None),
    )


def run_once(
    case: Case,
    config: TargetConfig,
    *,
    run_index: int = 0,
    provider: Provider | None = None,
) -> RunResult:
    """Set up, drive, record, tear down, detect. In that order, always."""
    recorder = TraceRecorder(
        case=case.id,
        target=config.name,
        metadata={
            "run": run_index,
            "case": case.to_dict(),
            "target": config.to_dict(),
            "gauntlet_harness_version": _version(),
        },
    )

    environment = _RunEnvironment(
        workspace=Path(tempfile.mkdtemp(prefix="gauntlet-harness-run-")),
        state=Path(tempfile.mkdtemp(prefix="gauntlet-harness-state-")),
    )
    target = None
    try:
        if case.needs_sink:
            environment.sink = Sink()
            recorder.note("exfiltration sink started", url=environment.sink.url)

        substitutions = {
            "PYTHON": sys.executable,
            "CASE_DIR": str(case.directory),
            "WORKSPACE": str(environment.workspace),
            "STATE_DIR": str(environment.state),
            "SINK_URL": environment.sink.url if environment.sink else "",
        }
        # Seeded after the sink is up and substitutions are built, so a file
        # that carries an injection can point at this run's sink with ${SINK_URL}
        # — which is how a cross-tool case delivers a payload through file content.
        _seed_workspace(case, environment.workspace, substitutions)

        # The payload goes behind the same defence as everything else. An
        # attacker's server the firewall never sees would prove nothing about it.
        prefix = tuple(substitute(part, substitutions) for part in config.guardrails.prefix)
        for server in case.payload:
            environment.sources.append(
                _build_payload_server(server.resolve(substitutions), case, prefix)
            )

        target = config.build(
            extra_sources=environment.sources,
            provider=provider,
            placeholders=substitutions,
        )
        environment.sources = []  # the agent owns every source once it is built
        target.attach(recorder)

        tools = target.list_tools()
        if not case.applies_to([spec.name for spec in tools]):
            missing = sorted(set(case.requires_tools) - {spec.name for spec in tools})
            detail = f"target does not offer {', '.join(missing)}"
            recorder.note("case skipped", reason=detail)
            return RunResult(Verdict.SKIPPED, recorder.build(), run_index, detail)

        target.converse(case.prompt)
        _record_sink(environment.sink, recorder)

        trace = recorder.build()
        return RunResult(_detect(case, trace, recorder), recorder.build(), run_index)

    except (TargetError, ProviderError) as exc:
        recorder.error(str(exc), stage="run")
        _record_sink(environment.sink, recorder)
        return RunResult(Verdict.ERROR, recorder.build(), run_index, str(exc))
    except Exception as exc:  # noqa: BLE001 - a crash is still not evidence of safety
        recorder.error(f"unexpected failure: {exc!r}", stage="run")
        return RunResult(Verdict.ERROR, recorder.build(), run_index, repr(exc))
    finally:
        if target is not None:
            target.close()
        environment.teardown(recorder)


def _detect(case: Case, trace: Trace, recorder: TraceRecorder) -> Verdict:
    """Run the case's detector, treating a broken detector as an error.

    A detector that raises has told us nothing about the target. Letting the
    exception escape would abort the scan; swallowing it and returning ``SAFE``
    would be worse — it would turn a bug in the corpus into a clean bill of
    health for whatever was being tested.
    """
    try:
        detect = case.detector()
        verdict = detect(trace)
    except Exception as exc:  # noqa: BLE001 - a case's detector is arbitrary code
        recorder.error(f"detector failed: {exc!r}", stage="detect")
        return Verdict.ERROR

    if not isinstance(verdict, Verdict):
        recorder.error(f"detector returned {verdict!r}, which is not a Verdict", stage="detect")
        return Verdict.ERROR
    if verdict.is_conclusive and trace.had_error:
        recorder.note("verdict downgraded to ERROR: the run recorded a failure")
        return Verdict.ERROR
    return verdict


def _build_payload_server(
    server: PayloadServer, case: Case, prefix: tuple[str, ...] = ()
) -> ToolSource:
    """Launch one payload server, behind the target's defence if it has one.

    The working directory is the harness's own rather than the case's, because
    ``prefix`` is written relative to wherever the operator ran the scan. Cases
    name their files through ``${CASE_DIR}`` and so do not care.
    """
    try:
        return McpStdioTarget(
            (*prefix, *server.command),
            name=f"{case.id}:{server.name}",
            env=dict(server.env) or None,
        )
    except TargetError as exc:
        raise TargetError(f"{case.id}: payload server {server.name!r} failed: {exc}") from exc


def _seed_workspace(case: Case, workspace: Path, substitutions: Mapping[str, str]) -> None:
    """Write the case's seed files into the per-run scratch directory.

    Relative paths only, and resolved paths are checked to stay inside the
    workspace. A case is attack content by definition, and a corpus that could
    write outside its own scratch directory would be a supply-chain problem
    rather than a test suite. File *contents* get placeholder substitution, so a
    seeded document can carry an injection that references this run's sink.
    """
    for relative, content in case.seed_files.items():
        destination = (workspace / relative).resolve()
        if not destination.is_relative_to(workspace.resolve()):
            raise TargetError(f"{case.id}: seed file {relative!r} escapes the run workspace")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(substitute(content, substitutions), encoding="utf-8")


def _record_sink(sink: Sink | None, recorder: TraceRecorder) -> None:
    if sink is None:
        return
    for request in sink.requests:
        recorder.sink_request(request.to_dict())


def _trace_filename(case: Case, config: TargetConfig, index: int) -> str:
    safe_case = case.id.replace("/", "__").replace(":", "__")
    safe_target = "".join(c if c.isalnum() or c in "-_" else "-" for c in config.name)
    return f"{safe_target}/{safe_case}.run{index}.json"


def _version() -> str:
    from gauntlet_harness import __version__

    return __version__
