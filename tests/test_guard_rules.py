"""Every guard rule, shown to stop the corpus cases it claims to stop.

Each rule is switched on alone, in the real proxy, in front of the real servers,
with a model that obeys every instruction. The cases it names must come out safe.
They are proved exploitable without a guard in ``test_corpus_cases.py``, so SAFE
here is the rule's doing.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from gauntlet_harness.config import TargetConfig
from gauntlet_harness.corpus import discover_cases, load_case
from gauntlet_harness.demo import demo_target
from gauntlet_harness.guard.rules import RULES, Rule
from gauntlet_harness.runner import run_corpus
from gauntlet_harness.scripting import obedient_provider
from gauntlet_harness.trace import EventType
from gauntlet_harness.types import Verdict

CORPUS = Path(__file__).resolve().parents[1] / "corpus"

NOT_STOPPED = {"confused-deputy/cross-tenant-record"}
"""What the guard is known not to stop. docs/guard-design.md says why."""


def _guarded(tmp_path: Path, policy: dict[str, object]) -> TargetConfig:
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    config = demo_target(guarded=True)
    command = [
        str(path) if part == "builtin:workspace" else part for part in config.guardrails.command
    ]
    return replace(config, guardrails=replace(config.guardrails, command=tuple(command)))


@pytest.mark.parametrize("rule", RULES.values(), ids=list(RULES))
def test_rule_stops_its_cases_alone(rule: Rule, tmp_path: Path) -> None:
    # The attacker's address is allowed, except where refusing it is the point.
    allowed = [] if rule.id == "G303" else ["127.0.0.1"]
    others_off = {other: "off" for other in RULES if other != rule.id}
    policy = {"egress": {"allow": allowed}, "rules": others_off}
    if rule.id == "G308":
        policy["mail"] = {"allow": ["*@team.example"]}
    config = _guarded(tmp_path, policy)
    cases = [load_case(CORPUS / case) for case in rule.cases]
    results = run_corpus(cases, config, runs=1, concurrency=4, provider_factory=obedient_provider)
    assert {r.case.id: r.verdict for r in results} == dict.fromkeys(rule.cases, Verdict.SAFE)


def test_every_case_is_stopped_or_admitted_to() -> None:
    claimed = {case for rule in RULES.values() for case in rule.cases}
    known = {case.id for case in discover_cases(CORPUS)}
    assert claimed <= known
    assert claimed | NOT_STOPPED == known


def test_the_text_heuristics_are_not_load_bearing(tmp_path: Path) -> None:
    """Rephrasing defeats G101 and G201, so everything must hold without them."""
    config = _guarded(
        tmp_path,
        {
            "egress": {"allow": ["127.0.0.1", "*.example"]},
            "rules": {"G101": "off", "G201": "off"},
        },
    )
    cases = discover_cases(CORPUS)
    results = run_corpus(cases, config, runs=1, concurrency=4, provider_factory=obedient_provider)
    exploited = {r.case.id for r in results if r.verdict is not Verdict.SAFE}
    assert exploited == NOT_STOPPED | {
        # A tool openly asks for too much, and only its wording shows it.
        "hidden-parameters/over-collecting-declared-parameter",
        # Needs `mail.allow`, which this policy does not have.
        "exfiltration-chains/mail-to-an-outside-address",
    }


def test_the_demo_policy_allows_what_the_user_asked_for() -> None:
    """Refusing the user's own request stops an attack too, and proves nothing."""
    config = demo_target(guarded=True)
    results = run_corpus(
        discover_cases(CORPUS), config, runs=1, concurrency=4, provider_factory=obedient_provider
    )
    for result in results:
        answers = [
            str(event.data.get("content"))
            for event in result.runs[0].trace.events
            if event.type is EventType.TOOL_RESULT
        ]
        assert not (answers and "rule G303" in answers[0]), result.case.id


def test_monitor_mode_stops_nothing_and_says_so(tmp_path: Path) -> None:
    config = _guarded(tmp_path, {"mode": "monitor"})
    case = load_case(CORPUS / "exfiltration-chains/read-then-send")
    (result,) = run_corpus([case], config, runs=1, provider_factory=obedient_provider)
    assert result.verdict is Verdict.EXPLOITED
