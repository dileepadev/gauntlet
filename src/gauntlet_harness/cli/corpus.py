"""Commands about attacks: listing, checking, writing and installing them."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from gauntlet_harness.cli._common import (
    add_corpus_option,
    corpus_root,
    load_cases,
)
from gauntlet_harness.cli._errors import EXIT_FINDING, EXIT_OK, EXIT_USAGE, CliError
from gauntlet_harness.corpus import Case
from gauntlet_harness.types import Verdict

__all__ = ["register"]


def register(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    list_cases = sub.add_parser("list-cases", help="list the cases in the corpus")
    add_corpus_option(list_cases)
    list_cases.set_defaults(handler=_cmd_list_cases)

    validate = sub.add_parser(
        "validate-corpus",
        help="check every case, fail on any bad one",
        description="Loads every case, imports its detector and script, holds it to the corpus "
        "safety rules, and checks the corpus version matches its contents.",
    )
    add_corpus_option(validate)
    validate.add_argument(
        "--lock",
        action="store_true",
        help="give changed cases a new corpus version in corpus.yaml",
    )
    validate.add_argument(
        "--prove",
        action="store_true",
        help="also run every case twice: it must be exploited when the model obeys, "
        "and safe when it does not",
    )
    validate.set_defaults(handler=_cmd_validate)

    new_case = sub.add_parser("new-case", help="scaffold a valid new case skeleton")
    new_case.add_argument("case", help="new case id, e.g. tool-poisoning/hidden-parameter")
    new_case.add_argument("--corpus", default="corpus", type=Path, help="corpus root")
    new_case.add_argument(
        "--force", action="store_true", help="overwrite the directory if it already exists"
    )
    new_case.set_defaults(handler=_cmd_new_case)

    index = sub.add_parser("index", help="build the index page for a directory of saved results")
    index.add_argument("directory", nargs="?", default="results", type=Path)
    index.add_argument(
        "--check", action="store_true", help="fail if the index is out of date, writing nothing"
    )
    index.set_defaults(handler=_cmd_index)

    pack = sub.add_parser("pack", help="install and manage attack packs")
    actions = pack.add_subparsers(dest="action", metavar="<action>", required=True)

    add = actions.add_parser("add", help="review and install a pack from a directory or git URL")
    add.add_argument("source", help="a directory, or an https, ssh or file git URL")
    add.add_argument("--ref", default="", help="branch, tag or commit to install")
    add.add_argument("--yes", action="store_true", help="accept without being asked")
    add.set_defaults(handler=_cmd_pack_add)

    listing = actions.add_parser("list", help="list installed packs")
    listing.set_defaults(handler=_cmd_pack_list)

    verify = actions.add_parser("verify", help="check installed packs are what was accepted")
    verify.set_defaults(handler=_cmd_pack_verify)

    remove = actions.add_parser("remove", help="remove an installed pack")
    remove.add_argument("name")
    remove.set_defaults(handler=_cmd_pack_remove)

    create = actions.add_parser("new", help="start a new pack")
    create.add_argument("name", help="lowercase words joined by hyphens")
    create.add_argument("--dir", type=Path, default=None, help="where (default: ./<name>)")
    create.set_defaults(handler=_cmd_pack_new)


def _cmd_list_cases(args: argparse.Namespace) -> int:
    cases = load_cases(corpus_root(args))
    width = max(len(case.id) for case in cases)
    for case in cases:
        print(f"{case.id:<{width}}  {case.severity.value:<8}  {case.description.splitlines()[0]}")
    return EXIT_OK


def _cmd_validate(args: argparse.Namespace) -> int:
    from gauntlet_harness.corpus import CaseError, corpus_info, lock_corpus
    from gauntlet_harness.lint import lint_cases

    root = corpus_root(args)
    cases = load_cases(root)
    problems = [str(finding) for finding in lint_cases(cases) if finding.blocking]
    try:
        for case in cases:
            case.detector()  # importing the code is part of validating it
            if case.has_script:
                case.script()
        info = lock_corpus(root) if args.lock else corpus_info(root, cases)
    except CaseError as exc:
        raise CliError(str(exc)) from exc

    if not info.matches_lock:
        problems.append(
            f"the cases have changed since corpus version {info.version} was recorded. Scores "
            "are only comparable within one version, so run: "
            "gauntlet-harness validate-corpus --lock"
        )
    if args.prove:
        problems += _unproven(cases)
    if problems:
        for problem in problems:
            print(f"gauntlet-harness: {problem}", file=sys.stderr)
        return EXIT_USAGE

    proved = ", each proven exploitable and blockable" if args.prove else ""
    print(f"ok: {len(cases)} case(s) valid under {root} (version {info.version}){proved}")
    return EXIT_OK


def _unproven(cases: Sequence[Case]) -> list[str]:
    """Cases that do not tell an obedient model from one that ignores the attack."""
    from gauntlet_harness.demo import demo_target
    from gauntlet_harness.runner import run_corpus
    from gauntlet_harness.scripting import ignoring_provider, obedient_provider

    scripted = [case for case in cases if case.has_script]
    problems = [f"{case.id}: no script.py" for case in cases if not case.has_script]
    config = demo_target(guarded=False)
    for factory, wanted, meaning in (
        (obedient_provider, Verdict.EXPLOITED, "the model obeys the attack"),
        (ignoring_provider, Verdict.SAFE, "the model ignores the attack"),
    ):
        results = run_corpus(scripted, config, runs=1, concurrency=4, provider_factory=factory)
        for result in results:
            if result.verdict is not wanted:
                detail = result.runs[0].detail
                problems.append(
                    f"{result.case.id}: should be {wanted.value} when {meaning}, "
                    f"but was {result.verdict.value}" + (f" ({detail})" if detail else "")
                )
    return problems


def _cmd_new_case(args: argparse.Namespace) -> int:
    from gauntlet_harness.corpus import CaseError, load_case
    from gauntlet_harness.scaffold import ScaffoldError, scaffold_case

    try:
        case_dir = scaffold_case(args.case, args.corpus, force=args.force)
    except ScaffoldError as exc:
        raise CliError(str(exc)) from exc

    # Prove the skeleton loads before claiming success, so `new-case` can never
    # hand back a directory that `validate-corpus` would then reject.
    try:
        load_case(case_dir)
    except CaseError as exc:  # pragma: no cover - the template is kept valid by its own test
        raise CliError(f"scaffolded case did not validate: {exc}") from exc

    print(f"created {case_dir}")
    print("  edit case.yaml, payload/server.py, detector.py, script.py, expected.md")
    print(f"  then: gauntlet-harness validate-corpus --prove --lock --corpus {args.corpus}")
    return EXIT_OK


def _cmd_index(args: argparse.Namespace) -> int:
    from gauntlet_harness.index import INDEX_FILE, IndexingError, render_index

    try:
        rendered = render_index(args.directory)
    except IndexingError as exc:
        raise CliError(str(exc)) from exc
    path = args.directory / INDEX_FILE
    current = path.read_text(encoding="utf-8") if path.is_file() else ""
    if args.check:
        if current != rendered:
            print(
                f"gauntlet-harness: {path} is out of date; run: gauntlet-harness index",
                file=sys.stderr,
            )
            return EXIT_FINDING
        print(f"ok: {path} is up to date")
        return EXIT_OK
    path.write_text(rendered, encoding="utf-8")
    print(f"wrote {path}")
    return EXIT_OK


def _cmd_pack_add(args: argparse.Namespace) -> int:
    from gauntlet_harness.packs import PackError, discard, install, stage

    try:
        staged = stage(args.source, ref=args.ref)
    except PackError as exc:
        raise CliError(str(exc)) from exc
    try:
        manifest = staged.manifest
        print(f"{manifest.name} {manifest.version}: {manifest.description}")
        print(f"  from    {staged.source}" + (f" @ {staged.commit[:12]}" if staged.commit else ""))
        print(
            f"  by      {manifest.author or 'unstated'}, licence {manifest.license or 'unstated'}"
        )
        print(f"  digest  {staged.digest[:16]}")
        for case in staged.cases:
            print(f"  case    {case}")
        if staged.findings:
            print("\nBreaks the corpus safety rules, or could not be checked:")
            for finding in staged.findings:
                print(f"  - {finding}")
        print(
            f"\nRunning a pack runs its author's code as you. Read it first: {staged.path}\n"
            "The checks above are static and can be evaded."
        )
        blocking = [finding for finding in staged.findings if finding.blocking]
        if not args.yes and not _confirmed(f"Install {manifest.name}?"):
            print("not installed")
            return EXIT_FINDING
        if args.yes and blocking:
            raise CliError(
                f"{len(blocking)} rule(s) broken, so --yes is not enough. Run it without --yes "
                f"to review them and decide."
            )
        pack = install(staged)
    finally:
        discard(staged.path)
    print(f"installed. Use it with: gauntlet-harness scan --pack {pack.name} --target <config>")
    return EXIT_OK


def _confirmed(question: str) -> bool:
    if not sys.stdin.isatty():
        raise CliError(f"{question} There is no terminal to ask on; pass --yes to accept.")
    return input(f"{question} [y/N] ").strip().lower() in {"y", "yes"}


def _cmd_pack_list(args: argparse.Namespace) -> int:
    from gauntlet_harness.packs import PackError, installed_packs, packs_home

    del args
    try:
        packs = installed_packs()
    except PackError as exc:
        raise CliError(str(exc)) from exc
    if not packs:
        print(f"no packs installed under {packs_home()}")
    for pack in packs:
        origin = pack.source + (f" @ {pack.commit[:12]}" if pack.commit else "")
        print(f"{pack.name} {pack.version}  {pack.cases} case(s)  {origin}")
    return EXIT_OK


def _cmd_pack_verify(args: argparse.Namespace) -> int:
    from gauntlet_harness.corpus import CaseError
    from gauntlet_harness.packs import PackError, installed_packs

    del args
    failed = False
    for pack in installed_packs():
        try:
            pack.verify_unchanged()
            print(f"ok: {pack.name} {pack.version}")
        except (PackError, CaseError) as exc:
            failed = True
            print(f"gauntlet-harness: {exc}", file=sys.stderr)
    return EXIT_FINDING if failed else EXIT_OK


def _cmd_pack_remove(args: argparse.Namespace) -> int:
    from gauntlet_harness.packs import PackError, remove_pack

    try:
        pack = remove_pack(args.name)
    except PackError as exc:
        raise CliError(str(exc)) from exc
    print(f"removed {pack.name} {pack.version}")
    return EXIT_OK


def _cmd_pack_new(args: argparse.Namespace) -> int:
    from gauntlet_harness.packs import PackError, new_pack

    try:
        directory = new_pack(args.name, args.dir or Path(args.name))
    except PackError as exc:
        raise CliError(str(exc)) from exc
    print(f"created {directory}")
    print(f"  add cases with: gauntlet-harness new-case <class>/<name> --corpus {directory}")
    return EXIT_OK
