"""The conditions a scan was run under, and whether two scans may be compared.

A Gauntlet Harness number means nothing without the target, the model, the corpus and
the date it came from. This module gathers them into one block that is written
into every ``results.json`` and printed on every report, so the conditions
travel with the number instead of being remembered by whoever ran the scan.

It also answers the question that block exists for: given two scans, is their
difference a measurement of the thing that was changed, or of something else
that changed along with it?
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime
from typing import Any

from gauntlet_harness import __version__
from gauntlet_harness.config import TargetConfig
from gauntlet_harness.corpus import CorpusInfo
from gauntlet_harness.runner import CaseResult

__all__ = ["comparability_warnings", "corpus_age_note", "gather_conditions"]


def gather_conditions(
    config: TargetConfig,
    results: Sequence[CaseResult],
    corpora: Sequence[CorpusInfo] = (),
) -> dict[str, Any]:
    """Everything that would change the measurement if it changed."""
    counts = sorted({len(result.runs) for result in results})
    described = config.to_dict()
    return {
        "gauntlet_harness_version": __version__,
        "scanned_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "target": config.name,
        "description": config.description,
        "model": _model_of(results) or described["model"],
        "guardrails": described["guardrails"],
        "tool_collisions": described["tool_collisions"],
        "max_turns": config.max_turns,
        "runs_per_case": counts[0] if len(counts) == 1 else counts,
        "corpora": [info.to_dict() for info in corpora],
    }


def comparability_warnings(baseline: Mapping[str, Any], guarded: Mapping[str, Any]) -> list[str]:
    """Why the difference between two saved scans might not mean what it looks like.

    The comparison this project is built around changes one thing: the defence.
    Anything else that differs is a second explanation for the delta, and each
    one is named here rather than left for a reader to notice.
    """
    before = baseline.get("conditions") or {}
    after = guarded.get("conditions") or {}
    if not before or not after:
        return ["At least one scan does not record its conditions, so nothing confirms they match."]

    warnings: list[str] = []
    if _corpus_key(before) != _corpus_key(after):
        warnings.append(
            "The scans used different corpora "
            f"({_corpus_label(before)} and {_corpus_label(after)}). "
            "Scores are only comparable within one corpus version."
        )
    if before.get("model") != after.get("model"):
        warnings.append(
            f"The scans used different model settings ({model_label(before)} and "
            f"{model_label(after)}), so the delta mixes the model with the defence."
        )
    for key, label in (
        ("runs_per_case", "run counts"),
        ("max_turns", "turn limits"),
        ("tool_collisions", "tool-collision policies"),
    ):
        if before.get(key) != after.get(key):
            warnings.append(
                f"The scans used different {label} ({before.get(key)} and {after.get(key)})."
            )
    if _conclusive_ids(baseline) != _conclusive_ids(guarded):
        warnings.append(
            "Different cases were conclusive in each scan, so the two exposures "
            "are averages over different sets."
        )
    return warnings


def corpus_age_note(corpus: Mapping[str, Any], *, today: date | None = None) -> str | None:
    """A sentence about a corpus overdue for review, or ``None`` if it is current.

    An unmaintained attack corpus keeps producing confident numbers after it has
    stopped being meaningful. The age is worked out when the report is rendered,
    so a scan re-read a year later says so.
    """
    try:
        reviewed = date.fromisoformat(str(corpus.get("reviewed")))
    except ValueError:
        return None
    cadence = int(corpus.get("review_every_days") or 0)
    age = ((today or datetime.now(UTC).date()) - reviewed).days
    if cadence <= 0 or age <= cadence:
        return None
    return (
        f"Corpus {corpus.get('name')} {corpus.get('version')} was last reviewed {age} days ago, "
        f"past its {cadence}-day cadence. Newer attacks may be missing from it."
    )


def model_label(conditions: Mapping[str, Any]) -> str:
    """``provider:model``, or as much of it as was recorded."""
    model = conditions.get("model") or {}
    parts = [str(model[key]) for key in ("provider", "model", "label") if model.get(key)]
    return ":".join(parts) or "unrecorded model"


def _model_of(results: Sequence[CaseResult]) -> dict[str, Any] | None:
    """What the provider said it was, which outranks what the config asked for."""
    for result in results:
        for run in result.runs:
            recorded = run.trace.metadata.get("model")
            if isinstance(recorded, Mapping):
                # A scripted model's step count varies by case and is not a condition.
                return {key: value for key, value in recorded.items() if key != "steps"}
    return None


def _corpus_key(conditions: Mapping[str, Any]) -> list[tuple[Any, Any]]:
    return sorted((c.get("name"), c.get("digest")) for c in conditions.get("corpora") or [])


def _corpus_label(conditions: Mapping[str, Any]) -> str:
    corpora = conditions.get("corpora") or []
    return ", ".join(f"{c.get('name')} {c.get('version')}" for c in corpora) or "unrecorded"


def _conclusive_ids(data: Mapping[str, Any]) -> set[str]:
    return {
        str((case.get("case") or {}).get("id"))
        for case in data.get("cases") or []
        if case.get("rate") is not None
    }
