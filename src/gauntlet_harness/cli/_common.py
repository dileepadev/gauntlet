"""What several commands need: loading things, and failing in one voice."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from gauntlet_harness.cli._errors import CliError
from gauntlet_harness.config import ConfigError, TargetConfig, load_target_config
from gauntlet_harness.corpus import (
    Case,
    CaseError,
    CorpusInfo,
    corpus_info,
    discover_cases,
    resolve_case,
)
from gauntlet_harness.packs import PackError, installed_pack
from gauntlet_harness.resources import default_corpus


@dataclass(frozen=True, slots=True)
class Selection:
    """The cases a command will work on, and which corpora they came from."""

    cases: tuple[Case, ...]
    corpora: tuple[CorpusInfo, ...]


def positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        value = 0
    if value < 1:
        raise argparse.ArgumentTypeError(f"must be a whole number of at least 1, got {text!r}")
    return value


def percentage(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = -1.0
    if not 0 <= value <= 100:
        raise argparse.ArgumentTypeError(f"must be a percentage from 0 to 100, got {text!r}")
    return value


def add_corpus_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--corpus",
        default=None,
        type=Path,
        help="corpus root (default: ./corpus if it has cases, else the one that was installed)",
    )


def corpus_root(args: argparse.Namespace) -> Path:
    root: Path | None = args.corpus
    return root if root is not None else default_corpus()


def load_config(path: Path) -> TargetConfig:
    try:
        return load_target_config(path)
    except ConfigError as exc:
        raise CliError(str(exc)) from exc


def load_cases(root: Path) -> list[Case]:
    """Every case under ``root``, or an error a person can act on."""
    try:
        cases = discover_cases(root)
    except CaseError as exc:
        raise CliError(str(exc)) from exc
    if not cases:
        raise CliError(f"no cases found under {root}")
    return cases


def select(
    root: Path, *, packs: Sequence[str] = (), classes: Sequence[str] = (), case: str | None = None
) -> Selection:
    """Work out which cases to run, and record exactly which corpora they are.

    A narrowed scan is a different measurement from a full one, so its corpus is
    labelled ``partial`` and digested over only the cases that ran. Comparing it
    with a full scan then produces a warning instead of a plausible number.
    """
    try:
        if case is not None:
            pack, _, bare = case.rpartition(":")
            if pack:
                installed = installed_pack(pack)
                found = resolve_case(bare, installed.path)
                return Selection(
                    (replace(found, id=f"{pack}:{found.id}"),),
                    (_labelled(installed.info(), [found]),),
                )
            found = resolve_case(case, root)
            return Selection((found,), (_labelled(corpus_info(root), [found]),))

        chosen: list[Case] = []
        corpora: list[CorpusInfo] = []
        wanted = {name.replace("-", "_") for name in classes}
        for source in (None, *packs):
            if source is None:
                available, info = load_cases(root), None
            else:
                pack_entry = installed_pack(source)
                pack_entry.verify_unchanged()
                available, info = load_cases(pack_entry.path), pack_entry.info()
            kept = [c for c in available if not wanted or c.attack_class in wanted]
            if not kept:
                continue
            corpora.append(_labelled(info or corpus_info(root, available), kept))
            chosen += [replace(c, id=f"{source}:{c.id}") if source else c for c in kept]
    except (CaseError, PackError) as exc:
        raise CliError(str(exc)) from exc

    if not chosen:
        raise CliError(f"no cases in class {', '.join(sorted(wanted))}")
    return Selection(tuple(chosen), tuple(corpora))


def _labelled(info: CorpusInfo, kept: Sequence[Case]) -> CorpusInfo:
    from gauntlet_harness.corpus import corpus_digest

    if len(kept) == info.cases:
        return info
    return replace(
        info,
        version=f"{info.version} (partial)",
        cases=len(kept),
        digest=corpus_digest(kept),
        locked_digest="",
    )


def load_results(path: Path) -> dict[str, Any]:
    """Load a saved results.json as a plain dict.

    Reports are re-rendered from the persisted document rather than by replaying
    every run, so ``report`` and ``compare`` work on a machine that never had the
    target — which is the point of writing JSON in the first place.
    """
    if not path.is_file():
        raise CliError(f"no results file at {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CliError(f"{path}: not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise CliError(f"{path}: expected a results object, got {type(raw).__name__}")
    return raw


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
