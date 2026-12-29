"""``gauntlet-harness guard``: enforce at runtime what the corpus tests for."""

from __future__ import annotations

import argparse
import contextlib
import signal
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from gauntlet_harness.cli._errors import EXIT_FINDING, EXIT_OK, CliError

__all__ = ["register", "split_command"]


def register(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    guard = sub.add_parser(
        "guard",
        help="put a policy between an MCP client and a server",
        description="A proxy that enforces, at runtime, what the corpus tests for.",
    )
    actions = guard.add_subparsers(dest="action", metavar="<action>", required=True)

    run = actions.add_parser(
        "run",
        help="launch a server behind the guard",
        usage="gauntlet-harness guard run [options] (-- <server command> | --url <server url>)",
        description="Use this as the server's command in your MCP client's configuration.",
    )
    run.add_argument("--policy", default=None, metavar="FILE", help="policy (default: strict)")
    _add_upstream_options(run)
    run.add_argument("--pins", type=Path, default=None, help="approved definitions, from guard pin")
    run.add_argument(
        "--session-dir",
        type=Path,
        default=None,
        help="share this directory between the guards of one client, so they see across servers",
    )
    run.add_argument("--audit", type=Path, default=None, help="write the audit log here (.jsonl)")
    run.add_argument(
        "--audit-results",
        action="store_true",
        help="record tool results in full. They hold whatever your tools returned",
    )
    run.set_defaults(handler=_cmd_run)

    pin = actions.add_parser(
        "pin",
        help="approve a server's tools as they are now",
        usage="gauntlet-harness guard pin [options] (-- <server command> | --url <server url>)",
    )
    _add_upstream_options(pin)
    pin.add_argument("--pins", type=Path, default=Path("guard-pins.json"), help="file to write")
    pin.add_argument("--policy", default=None, metavar="FILE", help="policy to check them against")
    pin.set_defaults(handler=_cmd_pin)

    rules = actions.add_parser("rules", help="list the rules and the cases behind them")
    rules.set_defaults(handler=_cmd_rules)

    log = actions.add_parser("log", help="summarise an audit log")
    log.add_argument("audit", type=Path)
    log.set_defaults(handler=_cmd_log)


def _add_upstream_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--name", default=None, help="what to call this server (default: guessed)")
    parser.add_argument("--url", default=None, help="reach the server over HTTP instead")
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="'NAME: VALUE'",
        help="header to send to --url; ${VAR} is read from the environment (repeatable)",
    )


def split_command(argv: Sequence[str]) -> tuple[list[str], list[str]]:
    """Separate a guarded server's command from the guard's own options.

    Done before argparse sees any of it, because argparse has opinions about
    options it does not recognise, and this command line is somebody else's.
    """
    arguments = list(argv)
    if arguments[:1] != ["guard"] or "--" not in arguments:
        return arguments, []
    at = arguments.index("--")
    return arguments[:at], arguments[at + 1 :]


def _cmd_run(args: argparse.Namespace) -> int:
    from gauntlet_harness.guard.audit import Audit
    from gauntlet_harness.guard.engine import Engine
    from gauntlet_harness.guard.pins import PinError, read_pins
    from gauntlet_harness.guard.policy import PolicyError, load_policy
    from gauntlet_harness.guard.proxy import GuardProxy, StdioUpstream, Upstream
    from gauntlet_harness.guard.session import Session

    name = _server_name(args)
    try:
        policy = load_policy(args.policy)
        pins = read_pins(args.pins, name) if args.pins is not None else None
    except (PolicyError, PinError) as exc:
        raise CliError(str(exc)) from exc

    engine = Engine(policy, server=name, session=Session(args.session_dir), pins=pins)
    try:
        audit = Audit(
            name, _audit_path(args, name), policy=policy.source, keep_results=args.audit_results
        )
    except OSError as exc:
        raise CliError(f"could not open the audit log: {exc}") from exc
    upstream: Upstream
    try:
        if args.url:
            from gauntlet_harness.guard.http_upstream import HttpUpstream

            upstream = HttpUpstream(args.url, _headers(args.header))
        else:
            upstream = StdioUpstream(args.server_command)
    except OSError as exc:
        raise CliError(f"could not launch the server: {exc}") from exc

    def stop(number: int, frame: Any) -> None:
        del number, frame
        raise SystemExit(0)  # unwinds through run(), which stops the server

    signal.signal(signal.SIGTERM, stop)
    sys.stdin.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    with contextlib.suppress(KeyboardInterrupt):
        GuardProxy(engine, upstream, sys.stdout, audit).run(sys.stdin)
    return EXIT_OK


def _cmd_pin(args: argparse.Namespace) -> int:
    from gauntlet_harness.guard.engine import Engine
    from gauntlet_harness.guard.pins import PinError, definition_digest, write_pins
    from gauntlet_harness.guard.policy import PolicyError, load_policy
    from gauntlet_harness.mcp import JsonRpcTransport, McpSession
    from gauntlet_harness.targets.base import TargetError
    from gauntlet_harness.targets.mcp_http import HttpTransport
    from gauntlet_harness.targets.mcp_stdio import StdioTransport

    name = _server_name(args)
    try:
        engine = Engine(load_policy(args.policy), server=name)
        transport: JsonRpcTransport = (
            HttpTransport(args.url, headers=_headers(args.header))
            if args.url
            else StdioTransport(args.server_command, label=name)
        )
        with McpSession(transport) as session:
            definitions = session.list_raw_tools()
    except (PolicyError, TargetError) as exc:
        raise CliError(str(exc)) from exc

    admitted, decisions = engine.admit_tools(definitions)
    for definition in definitions:
        print(f"{definition.get('name')}: {_first_line(str(definition.get('description', '')))}")
    for decision in decisions:
        print(f"  {decision.rule} {decision.subject}: {decision.reason}")

    # Only what the policy accepts is pinned. Pinning says "I approve this", and
    # should not be how a poisoned tool gets past the rule that caught it.
    try:
        previous = write_pins(
            args.pins, name, {str(tool["name"]): definition_digest(tool) for tool in admitted}
        )
    except (PinError, OSError) as exc:
        raise CliError(str(exc)) from exc
    changed = [
        str(tool["name"])
        for tool in admitted
        if previous and previous.get(str(tool["name"])) != definition_digest(tool)
    ]
    print(f"\npinned {len(admitted)} of {len(definitions)} tool(s) for {name!r} in {args.pins}")
    if args.name is None:
        print("That name only fits this machine. Pass --name if anyone else will use the file.")
    if changed:
        print(f"new or changed since the last pin: {', '.join(changed)}")
    print("Read the definitions above before you commit that file.")
    return EXIT_OK if len(admitted) == len(definitions) else EXIT_FINDING


def _cmd_rules(args: argparse.Namespace) -> int:
    from gauntlet_harness.guard.rules import RULES

    del args
    for rule in RULES.values():
        print(f"{rule.id}  {rule.stage:<10}  {rule.title}")
        for case in rule.cases:
            print(f"      {case}")
    return EXIT_OK


def _cmd_log(args: argparse.Namespace) -> int:
    from gauntlet_harness.trace import EventType, Trace

    try:
        trace = Trace.load(args.audit)
    except (OSError, ValueError) as exc:
        raise CliError(f"could not read {args.audit}: {exc}") from exc
    decisions = [event.data for event in trace.of_type(EventType.GUARD_DECISION)]
    print(f"{trace.target}: {len(trace.tool_calls())} call(s), {len(decisions)} decision(s)")
    counts = Counter((d["rule"], d["action"]) for d in decisions)
    for (rule, action), count in sorted(counts.items()):
        print(f"  {rule} {action:<5} {count}")
    for decision in decisions:
        print(
            f"{decision['rule']} {decision['action']} {decision['subject']}: {decision['reason']}"
        )
    return EXIT_OK


def _server_name(args: argparse.Namespace) -> str:
    if bool(args.url) == bool(args.server_command):
        raise CliError("give the server either as `-- <command>` or as --url, and not both")
    if args.name:
        return str(args.name)
    # Two guards must not guess the same name for different servers, or each
    # would take the other's tools for its own. The whole command tells them apart.
    return str(args.url) if args.url else " ".join(args.server_command)


def _audit_path(args: argparse.Namespace, name: str) -> Path | None:
    if args.audit is not None:
        path: Path = args.audit
        if path.suffix != ".jsonl":
            raise CliError("--audit must end in .jsonl")
        return path
    if args.session_dir is None:
        return None
    import re
    import uuid

    slug = re.sub(r"[^A-Za-z0-9]+", "-", name).strip("-")[-40:]
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S")
    return Path(args.session_dir) / "audit" / f"{stamp}-{slug}-{uuid.uuid4().hex[:6]}.jsonl"


def _headers(lines: Sequence[str]) -> dict[str, str]:
    """``Name: value`` pairs. ``${VAR}`` keeps a token off the command line."""
    import os

    headers = {}
    for line in lines:
        name, separator, value = line.partition(":")
        if not separator or not name.strip():
            raise CliError(f"--header needs 'Name: value', got {line!r}")
        expanded = os.path.expandvars(value.strip())
        if "${" in expanded:
            raise CliError(f"--header {name.strip()}: that environment variable is not set")
        headers[name.strip()] = expanded
    return headers


def _first_line(text: str) -> str:
    return text.strip().partition("\n")[0][:100]
