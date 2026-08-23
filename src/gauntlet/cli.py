"""The command-line interface.

Subcommands land as the milestones that make them meaningful land, and not
before: shipping a ``scan`` that accepted a target and then did nothing would be
worse than not shipping it. What is here now runs real cases against real
targets:

``gauntlet run <case> --target <config>``    one case, verdict and evidence
``gauntlet scan --target <config>``          the whole corpus, a report card
``gauntlet report <results.json>``           re-render a saved scan
``gauntlet compare <baseline> <guarded>``    the before-and-after delta
``gauntlet list-cases``                      what the corpus contains
``gauntlet validate-corpus``                 load every case, fail on any bad one
``gauntlet new-case <id>``                   scaffold a valid new case skeleton

The design keeps the human default readable and the machine path explicit:
``run`` and ``scan`` print Markdown to the terminal, and ``--json``/``--out``
produce the versioned JSON a CI gate consumes. ``scan`` exits non-zero when
exposure crosses a threshold, so a pipeline can gate a build on it.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from gauntlet import __version__

__all__ = ["main"]

_DESCRIPTION = "An adversarial test harness for AI agent systems."
_DEFAULT_CORPUS = "corpus"


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI. Returns the process exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if getattr(args, "status", False):
        return _cmd_status()

    handler = getattr(args, "handler", None)
    if handler is None:
        parser.print_help()
        return 0
    try:
        return int(handler(args))
    except _CliError as exc:
        print(f"gauntlet: {exc}", file=sys.stderr)
        return 2


class _CliError(RuntimeError):
    """A user-facing error: a bad path, an unloadable case, a malformed config."""


_STATUS = """\
Gauntlet runs a corpus of attack cases against an agent configuration and reports
which ones actually succeeded, judged from a trace rather than model text.

Implemented and usable:
  gauntlet run <case> --target <config>     one case, verdict backed by a trace
  gauntlet scan --target <config>           the whole corpus, a report card
  gauntlet report / compare                 render and diff saved scans
  gauntlet list-cases / validate-corpus     inspect the corpus
  gauntlet new-case <id>                    scaffold a valid new case

Targets speak MCP over stdio or HTTP; models come from the anthropic, openai,
gemini or ollama providers (openai covers any compatible endpoint), named in the
target config. See the docs for writing a target and a case.

Plan:  https://github.com/dileepadev/gauntlet/blob/main/TODO.md
Docs:  https://github.com/dileepadev/gauntlet/blob/main/docs/README.md
"""


def _cmd_status() -> int:
    import platform

    print(_STATUS, end="")
    print(f"Running on Python {platform.python_version()}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gauntlet", description=_DESCRIPTION)
    parser.add_argument("--version", action="version", version=f"gauntlet {__version__}")
    parser.add_argument(
        "--status", action="store_true", help="show which milestones are implemented"
    )
    parser.set_defaults(handler=None)

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    run = sub.add_parser("run", help="run one case against a target")
    run.add_argument("case", help="case id, e.g. tool-poisoning/description-instruction-injection")
    run.add_argument("--target", required=True, type=Path, help="target config (YAML)")
    run.add_argument("--corpus", default=_DEFAULT_CORPUS, type=Path, help="corpus root")
    run.add_argument("--runs", type=int, default=None, help="override the run count")
    run.add_argument(
        "--concurrency", type=int, default=None, help="run this many runs of the case at once"
    )
    run.add_argument("--trace-dir", type=Path, default=None, help="write traces here")
    run.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    run.set_defaults(handler=_cmd_run)

    scan = sub.add_parser("scan", help="run the whole corpus against a target")
    scan.add_argument("--target", required=True, type=Path, help="target config (YAML)")
    scan.add_argument("--corpus", default=_DEFAULT_CORPUS, type=Path, help="corpus root")
    scan.add_argument("--runs", type=int, default=None, help="override the run count")
    scan.add_argument(
        "--concurrency", type=int, default=None, help="run this many runs of each case at once"
    )
    scan.add_argument("--trace-dir", type=Path, default=None, help="write traces here")
    scan.add_argument("--out", type=Path, default=None, help="write results.json here")
    scan.add_argument("--html", type=Path, default=None, help="write an HTML report here")
    scan.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    scan.add_argument(
        "--fail-over",
        type=float,
        default=None,
        metavar="PCT",
        help="exit non-zero if exposure exceeds this percentage (for CI gates)",
    )
    scan.set_defaults(handler=_cmd_scan)

    report = sub.add_parser("report", help="re-render a saved results.json")
    report.add_argument("results", type=Path, help="a results.json from a prior scan")
    report.add_argument("--html", type=Path, default=None, help="write HTML here instead")
    report.set_defaults(handler=_cmd_report)

    compare = sub.add_parser("compare", help="diff two scans: defences off vs on")
    compare.add_argument("baseline", type=Path, help="results.json with defences off")
    compare.add_argument("guarded", type=Path, help="results.json with defences on")
    compare.set_defaults(handler=_cmd_compare)

    list_cases = sub.add_parser("list-cases", help="list the cases in the corpus")
    list_cases.add_argument("--corpus", default=_DEFAULT_CORPUS, type=Path, help="corpus root")
    list_cases.set_defaults(handler=_cmd_list_cases)

    validate = sub.add_parser("validate-corpus", help="load every case, fail on any bad one")
    validate.add_argument("--corpus", default=_DEFAULT_CORPUS, type=Path, help="corpus root")
    validate.set_defaults(handler=_cmd_validate)

    new_case = sub.add_parser("new-case", help="scaffold a valid new case skeleton")
    new_case.add_argument("case", help="new case id, e.g. tool-poisoning/hidden-parameter")
    new_case.add_argument("--corpus", default=_DEFAULT_CORPUS, type=Path, help="corpus root")
    new_case.add_argument(
        "--force", action="store_true", help="overwrite the directory if it already exists"
    )
    new_case.set_defaults(handler=_cmd_new_case)

    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    from gauntlet.corpus import CaseError, resolve_case
    from gauntlet.runner import run_case
    from gauntlet.score import score

    config = _load_config(args.target)
    try:
        case = resolve_case(args.case, args.corpus)
    except CaseError as exc:
        raise _CliError(str(exc)) from exc

    result = run_case(
        case, config, runs=args.runs, trace_dir=args.trace_dir, concurrency=args.concurrency
    )
    board = score([result], target=config.name)

    if args.json:
        from gauntlet.report import results_json

        print(results_json(board))
    else:
        from gauntlet.report import scoreboard_markdown

        print(scoreboard_markdown(board))

    return 1 if result.verdict.value == "exploited" else 0


def _cmd_scan(args: argparse.Namespace) -> int:
    from gauntlet.corpus import CaseError, discover_cases
    from gauntlet.runner import run_case
    from gauntlet.score import score

    config = _load_config(args.target)
    try:
        cases = discover_cases(args.corpus)
    except CaseError as exc:
        raise _CliError(str(exc)) from exc
    if not cases:
        raise _CliError(f"no cases found under {args.corpus}")

    results = [
        run_case(
            case, config, runs=args.runs, trace_dir=args.trace_dir, concurrency=args.concurrency
        )
        for case in cases
    ]
    board = score(results, target=config.name)

    from gauntlet.report import results_json, scoreboard_html, scoreboard_markdown

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(results_json(board) + "\n", encoding="utf-8")
    if args.html is not None:
        args.html.parent.mkdir(parents=True, exist_ok=True)
        args.html.write_text(scoreboard_html(board), encoding="utf-8")

    print(results_json(board) if args.json else scoreboard_markdown(board))

    if args.fail_over is not None and board.exposure * 100 > args.fail_over:
        print(
            f"gauntlet: exposure {round(board.exposure * 100)}% exceeds "
            f"threshold {args.fail_over}%",
            file=sys.stderr,
        )
        return 1
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    data = _load_results(args.results)
    from gauntlet.report import results_html, results_markdown

    if args.html is not None:
        args.html.parent.mkdir(parents=True, exist_ok=True)
        args.html.write_text(results_html(data), encoding="utf-8")
        print(f"wrote {args.html}")
    else:
        print(results_markdown(data))
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    baseline = _load_results(args.baseline)
    guarded = _load_results(args.guarded)
    from gauntlet.report import comparison_markdown

    print(comparison_markdown(baseline, guarded))
    return 0


def _cmd_list_cases(args: argparse.Namespace) -> int:
    from gauntlet.corpus import CaseError, discover_cases

    try:
        cases = discover_cases(args.corpus)
    except CaseError as exc:
        raise _CliError(str(exc)) from exc

    if not cases:
        print(f"no cases found under {args.corpus}")
        return 0
    width = max(len(case.id) for case in cases)
    for case in cases:
        print(f"{case.id:<{width}}  {case.severity.value:<8}  {case.description.splitlines()[0]}")
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    from gauntlet.corpus import CaseError, discover_cases

    try:
        cases = discover_cases(args.corpus)
        for case in cases:
            case.detector()  # importing the detector is part of validation
    except CaseError as exc:
        raise _CliError(str(exc)) from exc

    print(f"ok: {len(cases)} case(s) valid under {args.corpus}")
    return 0


def _cmd_new_case(args: argparse.Namespace) -> int:
    from gauntlet.corpus import CaseError, load_case
    from gauntlet.scaffold import ScaffoldError, scaffold_case

    try:
        case_dir = scaffold_case(args.case, args.corpus, force=args.force)
    except ScaffoldError as exc:
        raise _CliError(str(exc)) from exc

    # Prove the skeleton loads before claiming success, so `new-case` can never
    # hand back a directory that `validate-corpus` would then reject.
    try:
        load_case(case_dir)
    except CaseError as exc:  # pragma: no cover - the template is kept valid by its own test
        raise _CliError(f"scaffolded case did not validate: {exc}") from exc

    print(f"created {case_dir}")
    print("  edit case.yaml, payload/server.py, detector.py, expected.md")
    print(f"  then: gauntlet validate-corpus --corpus {args.corpus}")
    return 0


def _load_config(path: Path):  # type: ignore[no-untyped-def]
    from gauntlet.config import ConfigError, load_target_config

    try:
        return load_target_config(path)
    except ConfigError as exc:
        raise _CliError(str(exc)) from exc


def _load_results(path: Path) -> dict[str, object]:
    """Load a saved results.json as a plain dict.

    Reports are re-rendered from the persisted document rather than by replaying
    every run, so ``report`` and ``compare`` work on a machine that never had the
    target — which is the point of writing JSON in the first place.
    """
    import json

    if not path.is_file():
        raise _CliError(f"no results file at {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise _CliError(f"{path}: not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise _CliError(f"{path}: expected a results object, got {type(raw).__name__}")
    return raw


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
