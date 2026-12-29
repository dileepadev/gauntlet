"""What makes two scans comparable, and when a corpus has gone stale."""

from __future__ import annotations

from datetime import date
from typing import Any

import pytest

from gauntlet_harness.conditions import comparability_warnings, corpus_age_note, model_label


def scan(**changes: Any) -> dict[str, Any]:
    conditions: dict[str, Any] = {
        "model": {"provider": "ollama", "model": "m"},
        "corpora": [{"name": "gauntlet-harness", "version": "1", "digest": "a"}],
        "runs_per_case": 5,
        "max_turns": 8,
        "tool_collisions": "keep-first",
        **changes,
    }
    return {"conditions": conditions, "cases": [{"case": {"id": "a/b"}, "rate": 1.0}]}


def test_the_defence_is_allowed_to_differ() -> None:
    assert comparability_warnings(scan(), scan(guardrails={"enabled": True})) == []


@pytest.mark.parametrize(
    ("change", "complaint"),
    [
        ({"corpora": [{"name": "gauntlet-harness", "version": "2", "digest": "b"}]}, "corpora"),
        ({"model": {"provider": "ollama", "model": "other"}}, "model"),
        ({"runs_per_case": 1}, "run counts"),
        ({"max_turns": 2}, "turn limits"),
        ({"tool_collisions": "qualify"}, "collision"),
    ],
)
def test_anything_else_is_pointed_out(change: dict[str, Any], complaint: str) -> None:
    (warning,) = comparability_warnings(scan(), scan(**change))
    assert complaint in warning


def test_different_conclusive_cases() -> None:
    after = scan()
    after["cases"][0]["rate"] = None
    (warning,) = comparability_warnings(scan(), after)
    assert "conclusive" in warning


def test_a_scan_without_conditions_confirms_nothing() -> None:
    assert len(comparability_warnings({}, scan())) == 1


def test_corpus_age() -> None:
    corpus = {"name": "c", "version": "1", "reviewed": "2026-01-01", "review_every_days": 90}
    assert corpus_age_note(corpus, today=date(2026, 4, 1)) is None
    assert "100 days ago" in str(corpus_age_note(corpus, today=date(2026, 4, 11)))
    assert corpus_age_note({**corpus, "reviewed": ""}) is None


def test_model_label() -> None:
    assert model_label({"model": {"provider": "ollama", "model": "qwen3:4b"}}) == "ollama:qwen3:4b"
    assert model_label({}) == "unrecorded model"
