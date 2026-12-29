"""``gauntlet-harness init``: from nothing to a target config."""

from __future__ import annotations

import argparse
from pathlib import Path

from gauntlet_harness.cli._common import (
    write_text,
)
from gauntlet_harness.cli._errors import EXIT_OK, CliError

__all__ = ["register"]


def register(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    init = sub.add_parser(
        "init",
        help="write a first target config",
        description="Write a target config to edit, optionally converted from the MCP client "
        "configuration you already have. Credentials are named in the result, never copied.",
    )
    init.add_argument("path", nargs="?", default="target.yaml", type=Path)
    init.add_argument(
        "--from",
        dest="client_config",
        type=Path,
        default=None,
        metavar="FILE",
        help="convert this .mcp.json or claude_desktop_config.json",
    )
    init.add_argument("--force", action="store_true", help="overwrite an existing file")
    init.set_defaults(handler=_cmd_init)


def _cmd_init(args: argparse.Namespace) -> int:
    from gauntlet_harness.config import ConfigError, load_target_config
    from gauntlet_harness.starter import StarterError, starter_config

    if args.path.exists() and not args.force:
        raise CliError(f"{args.path} already exists; pass --force to overwrite it")
    try:
        text = starter_config(args.path.name, args.client_config)
    except StarterError as exc:
        raise CliError(str(exc)) from exc
    write_text(args.path, text)
    try:
        load_target_config(args.path)
    except ConfigError as exc:  # pragma: no cover - the template is held valid by its test
        raise CliError(f"the generated config does not load: {exc}") from exc

    print(f"wrote {args.path}")
    print("  set the model, then check the defences alone (no credentials needed):")
    print(f"    gauntlet-harness scan --target {args.path} --worst-case")
    print("  and then the whole system:")
    print(f"    gauntlet-harness scan --target {args.path}")
    return EXIT_OK
