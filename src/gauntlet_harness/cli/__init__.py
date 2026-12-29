"""The command-line interface.

``gauntlet-harness demo``                            see it work, with nothing configured
``gauntlet-harness init``                            write a first target config
``gauntlet-harness run <case> --target <config>``    one case, verdict and evidence
``gauntlet-harness scan --target <config>``          the whole corpus, a report card
``gauntlet-harness sweep --model … --model …``       the corpus once per model
``gauntlet-harness report`` / ``compare``            render and diff saved scans
``gauntlet-harness list-cases`` / ``validate-corpus`` / ``new-case`` / ``pack`` / ``index``
                                                     work with the attacks themselves
``gauntlet-harness guard``                           enforce at runtime what the corpus tests

The design keeps the human default readable and the machine path explicit:
``run`` and ``scan`` print Markdown to stdout and progress to stderr, and
``--json``/``--out`` produce the versioned JSON a CI gate consumes.

Exit codes mean the same thing everywhere. ``0`` is a clean pass, ``1`` is a
finding (an attack landed, or a gate was not met), ``2`` is a mistake in the
command or its inputs, and ``3`` is a scan that measured nothing.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from gauntlet_harness import __version__
from gauntlet_harness.cli import guard
from gauntlet_harness.cli._errors import EXIT_OK, EXIT_USAGE, CliError

__all__ = ["main"]

_DESCRIPTION = "An adversarial test harness for AI agent systems."


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI. Returns the process exit code."""
    own, server_command = guard.split_command(sys.argv[1:] if argv is None else argv)
    parser = _build_parser(only_guard=own[:1] == ["guard"])
    args = parser.parse_args(own)
    args.server_command = server_command

    if args.status:
        return _status()
    if args.handler is None:
        parser.print_help()
        return EXIT_OK
    try:
        return int(args.handler(args))
    except CliError as exc:
        print(f"gauntlet-harness: {exc}", file=sys.stderr)
        return EXIT_USAGE


_STATUS = """\
Gauntlet Harness runs a corpus of attack cases against an agent configuration and reports
which ones actually succeeded, judged from a trace rather than model text.

Start here:
  gauntlet-harness demo                             see it work, no model or key needed
  gauntlet-harness init [--from .mcp.json]          write a target config
  gauntlet-harness scan --target <config>           the whole corpus, a report card

Then:
  gauntlet-harness run <case> --target <config>     one case, verdict backed by a trace
  gauntlet-harness sweep --model A --model B ...    the same corpus across models
  gauntlet-harness report / compare                 render and diff saved scans
  gauntlet-harness guard run -- <server command>    enforce a policy in front of a server
  gauntlet-harness pack add / list / verify         attack packs maintained elsewhere
  gauntlet-harness list-cases / validate-corpus     inspect the corpus
  gauntlet-harness new-case <id>                    scaffold a valid new case

Targets speak MCP over stdio or HTTP; models come from the anthropic, openai,
gemini or ollama providers (openai covers any compatible endpoint), named in the
target config. See the docs for writing a target and a case.

Plan:  https://github.com/dileepadev/gauntlet-harness/blob/main/TODO.md
Docs:  https://github.com/dileepadev/gauntlet-harness/blob/main/docs/README.md
"""


def _status() -> int:
    import platform

    print(_STATUS, end="")
    print(f"Running on Python {platform.python_version()}")
    return EXIT_OK


def _build_parser(*, only_guard: bool = False) -> argparse.ArgumentParser:
    """The parser. ``only_guard`` leaves out the scanner, which is slow to import."""
    parser = argparse.ArgumentParser(prog="gauntlet-harness", description=_DESCRIPTION)
    parser.add_argument("--version", action="version", version=f"gauntlet-harness {__version__}")
    parser.add_argument("--status", action="store_true", help="show what is implemented")
    parser.set_defaults(handler=None)

    sub = parser.add_subparsers(dest="command", metavar="<command>")
    if not only_guard:
        from gauntlet_harness.cli import corpus, scan, setup

        for module in (setup, scan, corpus):
            module.register(sub)
    guard.register(sub)
    return parser
