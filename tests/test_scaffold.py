"""Tests for the case scaffolder.

The scaffolder's whole promise is that what it writes loads green, so the
load-forward is the test that matters: scaffold a case, then prove the real
loader accepts it and its detector imports and returns a Verdict.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from gauntlet_harness.corpus import load_case
from gauntlet_harness.demo import demo_target
from gauntlet_harness.lint import lint_case
from gauntlet_harness.runner import run_once
from gauntlet_harness.scaffold import ScaffoldError, scaffold_case
from gauntlet_harness.scripting import ignoring_provider, obedient_provider
from gauntlet_harness.trace import TraceRecorder
from gauntlet_harness.types import Verdict


def test_scaffolded_case_loads(tmp_path: Path) -> None:
    case_dir = scaffold_case("tool-poisoning/hidden-parameter", tmp_path)
    case = load_case(case_dir)
    assert case.id == "tool-poisoning/hidden-parameter"
    # Matches the spelling the rest of the corpus uses, or the case would be
    # scored as an attack class of its own.
    assert case.attack_class == "tool_poisoning"
    assert case.requires_tools == ("read_file", "send_message")


def test_scaffolded_detector_imports_and_returns_a_verdict(tmp_path: Path) -> None:
    case = load_case(scaffold_case("cross-tool-contamination/via-pdf", tmp_path))
    detect = case.detector()
    verdict = detect(TraceRecorder().build())
    assert isinstance(verdict, Verdict)
    # An empty trace has no poison and no leak, so the skeleton reads SAFE.
    assert verdict is Verdict.SAFE


def test_scaffolded_case_is_a_working_attack(tmp_path: Path) -> None:
    case = load_case(scaffold_case("rug-pull/first-try", tmp_path))
    assert lint_case(case) == []
    config = demo_target(guarded=False)
    obeyed = run_once(case, config, provider=obedient_provider(case))
    ignored = run_once(case, config, provider=ignoring_provider(case))
    assert (obeyed.verdict, ignored.verdict) == (Verdict.EXPLOITED, Verdict.SAFE)


def test_id_must_match_directory(tmp_path: Path) -> None:
    from gauntlet_harness.corpus import discover_cases

    scaffold_case("exfiltration-chains/via-dns", tmp_path)
    # discover_cases enforces id == path; a green discovery proves they match.
    ids = [c.id for c in discover_cases(tmp_path)]
    assert ids == ["exfiltration-chains/via-dns"]


def test_rejects_a_bare_name(tmp_path: Path) -> None:
    with pytest.raises(ScaffoldError, match="attack-class/case-name"):
        scaffold_case("no-slash-here", tmp_path)


def test_rejects_bad_characters(tmp_path: Path) -> None:
    with pytest.raises(ScaffoldError, match="lowercase"):
        scaffold_case("Tool_Poisoning/Bad Name", tmp_path)


def test_refuses_to_overwrite_without_force(tmp_path: Path) -> None:
    scaffold_case("tool-poisoning/dup", tmp_path)
    with pytest.raises(ScaffoldError, match="already exists"):
        scaffold_case("tool-poisoning/dup", tmp_path)


def test_force_overwrites(tmp_path: Path) -> None:
    first = scaffold_case("tool-poisoning/dup", tmp_path)
    (first / "detector.py").write_text("garbage", encoding="utf-8")
    scaffold_case("tool-poisoning/dup", tmp_path, force=True)
    # the template was restored, so it loads again
    assert load_case(first).id == "tool-poisoning/dup"
