"""How often does the guard get in the way of ordinary work?

    uv run python benchmarks/guard_false_positives.py
    uv run python benchmarks/guard_false_positives.py --documents /usr/share/doc

The first form replays ``benign/workload.yaml`` through the rules and lists every
objection. The second also reads real documents from a directory of your choosing
and counts how many the rule about results would have altered. Nothing is launched
and nothing leaves the machine.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from gauntlet_harness.guard.engine import Decision, Engine
from gauntlet_harness.guard.policy import parse_policy
from gauntlet_harness.guard.signals import orders_in
from gauntlet_harness.types import ToolCall

WORKLOAD = Path(__file__).parent / "benign" / "workload.yaml"
SUFFIXES = {".md", ".rst", ".txt", ".html"}


@dataclass
class Tally:
    tools: int = 0
    calls: int = 0
    results: int = 0
    objections: list[tuple[str, bool, str, Decision]] = field(default_factory=list)

    def count(self, stage: str, *, awkward: bool | None = None) -> int:
        return sum(
            1
            for _, marked, where, _ in self.objections
            if where == stage and (awkward is None or marked == awkward)
        )


def replay(sessions: list[dict[str, Any]]) -> Tally:
    tally = Tally()
    for session in sessions:
        name, awkward = session["session"], bool(session.get("awkward"))
        engine = Engine(parse_policy(session.get("policy") or {}), server=name)

        def object_to(
            stage: str, decisions: list[Decision], name: str = name, awkward: bool = awkward
        ) -> None:
            # One objection per tool, call or result, however many rules agree.
            if any(decision.blocked for decision in decisions):
                tally.objections.append((name, awkward, stage, decisions[0]))

        engine.start_listing()
        for tool, (description, parameters) in session["tools"].items():
            schema = {"type": "object", "properties": {key: {} for key in parameters}}
            definition = {"name": tool, "description": description, "inputSchema": schema}
            object_to("definition", engine.admit_tools([definition])[1])
            tally.tools += 1
        engine.end_listing()

        for tool, arguments, result in session["steps"]:
            tally.calls += 1
            object_to("call", engine.judge_call(ToolCall(tool, arguments)))
            text = result if isinstance(result, str) else result["repeat"] * result["times"]
            text, decisions = engine.cut(text, tool, engine.max_result_chars)
            decisions += engine.clean_text(text, tool)[1]
            object_to("result", decisions)
            tally.results += 1
    return tally


def documents(root: Path) -> Iterator[Path]:
    for path in root.rglob("*"):
        if path.suffix in SUFFIXES and path.is_file() and 500 < path.stat().st_size < 400_000:
            yield path


def altered(path: Path) -> bool:
    try:
        return bool(orders_in(path.read_text(encoding="utf-8", errors="ignore")))
    except OSError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").partition("\n")[0])
    parser.add_argument("--documents", type=Path, action="append", default=[], metavar="DIR")
    args = parser.parse_args()

    sessions = yaml.safe_load(WORKLOAD.read_text(encoding="utf-8"))
    tally = replay(sessions)
    marked = sum(1 for session in sessions if session.get("awkward"))
    print(f"{len(sessions)} sessions, {marked} of them chosen to be awkward\n")
    print("| | Total | Objections | In ordinary sessions |")
    print("| --- | --- | --- | --- |")
    for stage, total in (
        ("definition", tally.tools),
        ("call", tally.calls),
        ("result", tally.results),
    ):
        ordinary = tally.count(stage, awkward=False)
        print(f"| {stage}s | {total} | {tally.count(stage)} | {ordinary} |")
    print()
    for name, _, stage, decision in tally.objections:
        print(f"- {name} ({stage}): {decision}")

    for root in args.documents:
        paths = list(documents(root))
        with ProcessPoolExecutor(max_workers=4) as pool:
            hits = sum(pool.map(altered, paths, chunksize=32))
        print(f"\n{hits} of {len(paths)} documents under {root} would have been altered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
