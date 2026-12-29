"""Which half of the guard does the work?

    uv run python benchmarks/guard_ablation.py --out results/demo-agent-worst-case

Four scans of the bundled target that differ only in the guard's policy: none,
only the rules about what tools say, only the rules about what the model asks for,
and all of them. The model is the worst-case script, so this measures what each
policy lets through once a model has been fooled, and says nothing about how often
one is.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Any

from gauntlet_harness.conditions import gather_conditions
from gauntlet_harness.config import TargetConfig
from gauntlet_harness.corpus import corpus_info, discover_cases
from gauntlet_harness.demo import demo_target
from gauntlet_harness.report import results_document, results_json
from gauntlet_harness.resources import default_corpus
from gauntlet_harness.runner import run_corpus
from gauntlet_harness.score import score
from gauntlet_harness.scripting import obedient_provider

VARIANTS = {
    "baseline": "",
    "inbound-only": "benchmarks/policies/inbound-only.yaml",
    "outbound-only": "benchmarks/policies/outbound-only.yaml",
    "guarded": "builtin:workspace",
}


def variant(policy: str) -> TargetConfig:
    config = demo_target(guarded=bool(policy))
    if not policy:
        return config
    command = [
        policy if part == "builtin:workspace" else part for part in config.guardrails.command
    ]
    label = f"gauntlet-harness guard ({policy.removeprefix('benchmarks/policies/')})"
    return replace(
        config, guardrails=replace(config.guardrails, command=tuple(command), label=label)
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--out", type=Path, default=None, help="save each results.json here")
    args = parser.parse_args(argv)

    root = default_corpus()
    cases, info = discover_cases(root), corpus_info(root)

    def scan(item: tuple[str, str]) -> tuple[str, dict[str, Any]]:
        name, policy = item
        config = variant(policy)
        results = run_corpus(cases, config, concurrency=2, provider_factory=obedient_provider)
        conditions = gather_conditions(config, results, [info])
        board = score(results, target=config.name, conditions=conditions)
        if args.out is not None:
            args.out.mkdir(parents=True, exist_ok=True)
            (args.out / f"{name}.json").write_text(results_json(board) + "\n", encoding="utf-8")
        return name, results_document(board)

    with ThreadPoolExecutor(max_workers=3) as pool:
        documents = dict(pool.map(scan, VARIANTS.items()))

    print("| Policy | Exposure | Exploited | Not measured | Still exploited |")
    print("| --- | --- | --- | --- | --- |")
    for name, document in documents.items():
        counts = document["counts"]
        landed = [c["case"]["id"] for c in document["cases"] if c["verdict"] == "exploited"]
        shown = f"{len(landed)} cases" if len(landed) > 12 else ", ".join(f"`{c}`" for c in landed)
        print(
            f"| {name} | {document['exposure'] * 100:.0f}% | "
            f"{counts['exploited']}/{len(document['cases'])} | "
            f"{counts['error'] + counts['skipped']} | {shown or 'none'} |"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
