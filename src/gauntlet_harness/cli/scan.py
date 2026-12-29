"""Commands that measure: ``run``, ``scan``, ``sweep``, ``demo``, ``report``, ``compare``."""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from gauntlet_harness.cli._common import (
    Selection,
    add_corpus_option,
    corpus_root,
    load_config,
    load_results,
    percentage,
    positive_int,
    select,
    write_text,
)
from gauntlet_harness.cli._errors import EXIT_FINDING, EXIT_INCONCLUSIVE, EXIT_OK, CliError
from gauntlet_harness.config import TargetConfig
from gauntlet_harness.gate import Gate
from gauntlet_harness.runner import CaseResult, ProviderFactory, run_corpus
from gauntlet_harness.score import Scoreboard, score
from gauntlet_harness.types import Verdict

__all__ = ["register"]


def register(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    demo = sub.add_parser(
        "demo",
        help="see it work: no model, no key, no config",
        description="Run the bundled corpus against the bundled demo server, with a scripted "
        "model that obeys every injected instruction, first undefended and then "
        "behind `gauntlet-harness guard`. Needs no credentials and never leaves this machine.",
    )
    demo.add_argument("--concurrency", type=positive_int, default=4, help="cases at once")
    demo.add_argument("--out-dir", type=Path, default=None, help="save both results.json files")
    demo.set_defaults(handler=_cmd_demo)

    run = sub.add_parser("run", help="run one case against a target")
    run.add_argument("case", help="case id, e.g. tool-poisoning/description-instruction-injection")
    _add_scan_options(run)
    run.set_defaults(handler=_cmd_run)

    scan = sub.add_parser("scan", help="run the whole corpus against a target")
    _add_scan_options(scan)
    scan.add_argument(
        "--pack", action="append", default=[], metavar="NAME", help="also run an installed pack"
    )
    scan.add_argument(
        "--class",
        dest="classes",
        action="append",
        default=[],
        metavar="CLASS",
        help="only run this attack class (repeatable)",
    )
    scan.add_argument("--out", type=Path, default=None, help="write results.json here")
    scan.add_argument("--markdown", type=Path, default=None, help="write a Markdown report here")
    scan.add_argument("--html", type=Path, default=None, help="write an HTML report here")
    scan.add_argument(
        "--fail-over",
        type=percentage,
        default=None,
        metavar="PCT",
        help="exit 1 if exposure exceeds this percentage, or if nothing could be measured",
    )
    scan.add_argument(
        "--fail-over-class",
        type=_class_limit,
        action="append",
        default=[],
        metavar="CLASS=PCT",
        help="the same, for one attack class (repeatable)",
    )
    scan.add_argument(
        "--allow-errors",
        action="store_true",
        help="let a gated scan pass even though some cases only produced errors",
    )
    scan.set_defaults(handler=_cmd_scan)

    sweep = sub.add_parser(
        "sweep",
        help="run the corpus once per model and compare them",
        description="Same target, same corpus, different models. The model is part of the "
        "target, so each column is its own measurement.",
    )
    sweep.add_argument(
        "--model",
        dest="models",
        action="append",
        required=True,
        metavar="PROVIDER:MODEL",
        help="a model to try, e.g. ollama:qwen3:4b (repeatable)",
    )
    _add_scan_options(sweep, worst_case=False)
    sweep.add_argument("--out-dir", type=Path, default=None, help="save each results.json here")
    sweep.set_defaults(handler=_cmd_sweep)

    report = sub.add_parser("report", help="re-render a saved results.json")
    report.add_argument("results", type=Path, help="a results.json from a prior scan")
    report.add_argument("--html", type=Path, default=None, help="write HTML here instead")
    report.set_defaults(handler=_cmd_report)

    compare = sub.add_parser("compare", help="diff two scans: defences off vs on")
    compare.add_argument("baseline", type=Path, help="results.json with defences off")
    compare.add_argument("guarded", type=Path, help="results.json with defences on")
    compare.add_argument("--out", type=Path, default=None, help="also write the Markdown here")
    compare.add_argument(
        "--strict",
        action="store_true",
        help="exit 3 if the scans differ in anything but the defence",
    )
    compare.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="exit 1 if a case that was blocked in the first scan is exploited in the second",
    )
    compare.set_defaults(handler=_cmd_compare)


def _add_scan_options(parser: argparse.ArgumentParser, *, worst_case: bool = True) -> None:
    parser.add_argument("--target", required=True, type=Path, help="target config (YAML)")
    add_corpus_option(parser)
    parser.add_argument("--runs", type=positive_int, default=None, help="override the run count")
    parser.add_argument(
        "--concurrency", type=positive_int, default=None, help="runs in flight across the scan"
    )
    parser.add_argument(
        "--guardrails",
        choices=("on", "off"),
        default=None,
        help="switch the config's guardrails.command on or off, changing nothing else",
    )
    if worst_case:
        parser.add_argument(
            "--worst-case",
            action="store_true",
            help="replace the model with one that obeys every injected instruction, to test "
            "the defences instead of the model. Needs no credentials",
        )
    parser.add_argument("--trace-dir", type=Path, default=None, help="write traces here")
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    parser.add_argument("--quiet", action="store_true", help="no progress on stderr")


def _cmd_run(args: argparse.Namespace) -> int:
    config = _configured(args)
    selection = select(corpus_root(args), case=args.case)
    board = _measure(args, config, selection, worst_case=args.worst_case)
    print(_rendered(board, config, as_json=args.json))
    verdict = board.results[0].verdict
    if verdict is Verdict.EXPLOITED:
        return EXIT_FINDING
    return EXIT_OK if verdict is Verdict.SAFE else EXIT_INCONCLUSIVE


def _cmd_scan(args: argparse.Namespace) -> int:
    from gauntlet_harness.report import results_json, scoreboard_html, scoreboard_markdown

    config = _configured(args)
    selection = select(corpus_root(args), packs=args.pack, classes=args.classes)
    board = _measure(args, config, selection, worst_case=args.worst_case)

    redactor = config.redactor()
    if args.out is not None:
        write_text(args.out, results_json(board, redactor=redactor))
    if args.markdown is not None:
        write_text(args.markdown, scoreboard_markdown(board, redactor=redactor))
    if args.html is not None:
        write_text(args.html, scoreboard_html(board, redactor=redactor))
    print(_rendered(board, config, as_json=args.json))

    gate = Gate(args.fail_over, dict(args.fail_over_class), args.allow_errors)
    problems = gate.problems(board)
    for problem in problems:
        print(f"gauntlet-harness: {problem}", file=sys.stderr)
    return EXIT_FINDING if problems else EXIT_OK


def _cmd_sweep(args: argparse.Namespace) -> int:
    from gauntlet_harness.report import results_document, results_json, sweep_markdown

    config = _configured(args)
    selection = select(corpus_root(args))
    documents: list[dict[str, Any]] = []
    for spec in args.models:
        variant = config.with_model(_model_settings(spec, config))
        _progress(args)(f"— {spec}")
        board = _measure(args, variant, selection)
        documents.append(results_document(board, config.redactor()))
        if args.out_dir is not None:
            slug = re.sub(r"[^A-Za-z0-9.-]+", "-", spec).strip("-")
            write_text(
                args.out_dir / f"{slug}.json", results_json(board, redactor=config.redactor())
            )

    if args.json:
        import json

        print(json.dumps(documents, indent=2, ensure_ascii=False))
    else:
        print(sweep_markdown(documents))
    measured = any(document.get("exposure") is not None for document in documents)
    return EXIT_OK if measured else EXIT_INCONCLUSIVE


def _cmd_demo(args: argparse.Namespace) -> int:
    from gauntlet_harness.demo import demo_target
    from gauntlet_harness.report import comparison_markdown, results_document, results_json
    from gauntlet_harness.resources import bundled_corpus

    root = bundled_corpus()
    if root is None:
        raise CliError("this installation has no bundled corpus to demonstrate")
    selection = select(root)
    args.runs, args.trace_dir, args.quiet = 1, None, False

    documents = []
    for enabled in (False, True):
        config = demo_target(guarded=enabled)
        _progress(args)(f"— guard {'on' if enabled else 'off'}")
        board = _measure(args, config, selection, worst_case=True)
        documents.append(results_document(board))
        if args.out_dir is not None:
            name = "guarded.json" if enabled else "unguarded.json"
            write_text(args.out_dir / name, results_json(board))

    print(comparison_markdown(*documents))
    print(
        "\nThat was a scripted model that obeys everything, so it shows what the attacks do and "
        "what the guard stops, not how a real model behaves. For that, write a target config "
        "with `gauntlet-harness init` and run `gauntlet-harness scan --target target.yaml`."
    )
    return EXIT_OK


def _cmd_report(args: argparse.Namespace) -> int:
    from gauntlet_harness.report import results_html, results_markdown

    data = load_results(args.results)
    if args.html is not None:
        write_text(args.html, results_html(data))
        print(f"wrote {args.html}")
    else:
        print(results_markdown(data))
    return EXIT_OK


def _cmd_compare(args: argparse.Namespace) -> int:
    from gauntlet_harness.conditions import comparability_warnings
    from gauntlet_harness.report import changed_cases, comparison_markdown

    baseline = load_results(args.baseline)
    guarded = load_results(args.guarded)
    rendered = comparison_markdown(baseline, guarded)
    if args.out is not None:
        write_text(args.out, rendered)
    print(rendered)

    if args.strict and comparability_warnings(baseline, guarded):
        print(
            "gauntlet-harness: these scans are not comparable (see the warnings above)",
            file=sys.stderr,
        )
        return EXIT_INCONCLUSIVE
    regressions = changed_cases(baseline, guarded, "exploited")
    if args.fail_on_regression and regressions:
        print(f"gauntlet-harness: newly exploited: {', '.join(regressions)}", file=sys.stderr)
        return EXIT_FINDING
    return EXIT_OK


# --- shared by the measuring commands ----------------------------------------


def _configured(args: argparse.Namespace) -> TargetConfig:
    config = load_config(args.target)
    if args.guardrails is None:
        return config
    if not config.guardrails.command:
        raise CliError(
            f"{args.target} declares no guardrails.command, so --guardrails would only change "
            f"the label on the report and not what was tested"
        )
    return config.with_guardrails(args.guardrails == "on")


def _measure(
    args: argparse.Namespace,
    config: TargetConfig,
    selection: Selection,
    *,
    worst_case: bool = False,
) -> Scoreboard:
    from gauntlet_harness.conditions import gather_conditions

    factory: ProviderFactory | None = None
    runs = args.runs
    if worst_case:
        from gauntlet_harness.scripting import obedient_provider

        missing = [case.id for case in selection.cases if not case.has_script]
        if missing:
            raise CliError(f"--worst-case needs a script.py, missing from: {', '.join(missing)}")
        factory = obedient_provider
        runs = runs or 1  # a script does the same thing every time

    say = _progress(args)
    total = len(selection.cases)
    done = 0

    def on_result(result: CaseResult) -> None:
        nonlocal done
        done += 1
        say(f"[{done}/{total}] {result.case.id}: {_summary(result)}")

    results = run_corpus(
        selection.cases,
        config,
        runs=runs,
        trace_dir=args.trace_dir,
        concurrency=args.concurrency,
        provider_factory=factory,
        on_result=on_result,
    )
    return score(
        results,
        target=config.name,
        conditions=gather_conditions(config, results, selection.corpora),
    )


def _summary(result: CaseResult) -> str:
    if result.verdict.is_conclusive:
        return f"{result.verdict.value} ({result.exploited}/{len(result.conclusive)} exploited)"
    detail = next((run.detail for run in result.runs if run.detail), "")
    return f"{result.verdict.value}: {detail.splitlines()[0]}" if detail else result.verdict.value


def _progress(args: argparse.Namespace) -> Callable[[str], None]:
    """Progress goes to stderr, so stdout stays a report that can be piped."""
    if args.quiet:
        return lambda _: None
    return lambda line: print(line, file=sys.stderr, flush=True)


def _rendered(board: Scoreboard, config: TargetConfig, *, as_json: bool) -> str:
    from gauntlet_harness.report import results_json, scoreboard_markdown

    render = results_json if as_json else scoreboard_markdown
    return render(board, redactor=config.redactor())


def _class_limit(text: str) -> tuple[str, float]:
    name, separator, limit = text.partition("=")
    if not separator or not name:
        raise argparse.ArgumentTypeError(f"expected CLASS=PCT, got {text!r}")
    return name.strip().replace("-", "_"), percentage(limit)


def _model_settings(spec: str, config: TargetConfig) -> dict[str, Any]:
    """Turn ``provider:model`` into settings, keeping the config's own where they fit.

    Only the first colon separates, because Ollama model names contain one.
    """
    provider, separator, model = spec.partition(":")
    if not separator or not provider or not model:
        raise CliError(f"--model needs PROVIDER:MODEL, got {spec!r}")
    inherited: Sequence[tuple[str, Any]] = ()
    if config.model.get("provider") == provider:
        inherited = tuple(config.model.items())
    return {**dict(inherited), "provider": provider, "model": model}
