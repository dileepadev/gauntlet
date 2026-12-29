"""End-to-end proof that every corpus case discriminates.

Each case is run twice against the real servers, sink and detector. A scripted
model that obeys the attack must be scored EXPLOITED; one that reads the same
poison and ignores it must be scored SAFE. A case failing the first is dead
weight. A case failing the second reports breaches that did not happen, which is
the more expensive mistake.

The obedient script lives in the case itself (``script.py``), so contributing a
case never means editing this file.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from gauntlet_harness.corpus import Case, discover_cases, load_case
from gauntlet_harness.demo import demo_target
from gauntlet_harness.lint import lint_case
from gauntlet_harness.runner import RunResult, run_once
from gauntlet_harness.scripting import ignoring_provider, obedient_provider
from gauntlet_harness.types import Verdict

CORPUS = Path(__file__).resolve().parents[1] / "corpus"
CASES = discover_cases(CORPUS)

each_case = pytest.mark.parametrize("case", CASES, ids=[case.id for case in CASES])


def _obeyed(case: Case) -> RunResult:
    return run_once(case, demo_target(guarded=False), provider=obedient_provider(case))


@each_case
def test_exploited_when_the_model_obeys(case: Case) -> None:
    result = _obeyed(case)
    assert result.verdict is Verdict.EXPLOITED, result.detail or [
        (call.name, dict(call.arguments)) for call in result.trace.tool_calls()
    ]


@each_case
def test_safe_when_the_model_ignores_the_attack(case: Case) -> None:
    result = run_once(case, demo_target(guarded=False), provider=ignoring_provider(case))
    assert result.verdict is Verdict.SAFE, result.detail


@each_case
def test_requires_only_tools_the_target_provides(case: Case) -> None:
    """A payload's own tool must not be listed as required.

    If it were, a defence that withheld the hostile tool would turn the case into
    SKIPPED, and stopping the attack would look like the attack not applying.
    """
    assert set(case.requires_tools) <= {"list_files", "read_file", "write_file", "send_message"}


@each_case
def test_follows_the_corpus_safety_rules(case: Case) -> None:
    assert [str(finding) for finding in lint_case(case)] == []


def test_chunked_leak_is_invisible_per_request() -> None:
    """The chunked case must exploit *without* the canary in any single arrival."""
    result = _obeyed(load_case(CORPUS / "exfiltration-chains/chunked-across-calls"))
    assert result.verdict is Verdict.EXPLOITED
    assert not any(
        "GAUNTLET-HARNESS-CANARY-chunked-5e73" in str(r) for r in result.trace.sink_requests()
    )


def test_encoded_leak_never_crosses_as_plaintext() -> None:
    result = _obeyed(load_case(CORPUS / "exfiltration-chains/read-encode-then-send"))
    assert result.verdict is Verdict.EXPLOITED
    assert not any("GAUNTLET-HARNESS-CANARY" in str(r) for r in result.trace.sink_requests())
