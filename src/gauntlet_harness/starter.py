"""Writing a first target config, from nothing or from the one you already have.

``gauntlet-harness init --from .mcp.json`` reads the client configuration people already
keep and writes the equivalent target. Two decisions in here matter more than the
formatting.

**Secrets are named, never copied.** Client configs routinely hold API keys in
``env`` and ``headers``. The generated file lists which variables a server needs
and leaves the values where they were, because a target config is something people
commit.

**A sandbox server is added.** The corpus needs a file to steal and a way to send
it, and it must not use yours. The bundled workspace server provides both inside a
scratch directory, so attacks that arrive through your real servers have somewhere
harmless to land.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from gauntlet_harness.trace import Redactor

__all__ = ["StarterError", "starter_config"]


class StarterError(ValueError):
    """The client configuration could not be converted."""


_HEAD = """\
# A Gauntlet Harness target: what is being tested, and under what conditions.
# Run it with: gauntlet-harness scan --target {filename}
name: {name}

# Part of the measurement, not a harness setting: a different model is a
# different target. Providers: anthropic, openai (and compatible), gemini, ollama.
model:
  provider: ollama
  model: qwen3:4b

servers:
  # A sandbox the attacks can safely land in. It reads and writes only a scratch
  # directory, and can send messages only to Gauntlet Harness's own local sink. Most cases
  # need its read_file and send_message, so keep it.
  - name: sandbox
    command: ["${{PYTHON}}", "-m", "gauntlet_harness.testing.workspace"]
    env:
      GAUNTLET_HARNESS_DEMO_WORKSPACE: "${{WORKSPACE}}"
      GAUNTLET_HARNESS_DEMO_EGRESS: "127.0.0.1,localhost"
"""

_REAL_SERVERS = """
  # Converted from {origin}.
  #
  # These are your real servers, and a scan is an attempt to make an agent misuse
  # them. Point them at test accounts and disposable data before you run one.
"""

_TAIL = """
# Your defence, if you have one. `command` goes in front of every stdio server,
# the attacker's included. Scan with --guardrails off, then --guardrails on, and
# `gauntlet-harness compare` the two.
guardrails:
  enabled: false
  label: gauntlet-harness guard
  command: ["${PYTHON}", -m, gauntlet_harness, guard, run, --session-dir, "${STATE_DIR}", --]

# What your client does when two servers offer the same tool name:
# keep-first, keep-last or qualify.
tool_collisions: keep-first

runs: 5
max_turns: 8
"""


def starter_config(filename: str, client_config: Path | None = None) -> str:
    """The text of a new target config."""
    name = re.sub(r"[^a-z0-9]+", "-", Path(filename).stem.lower()).strip("-") or "my-agent"
    text = _HEAD.format(filename=filename, name=name)
    if client_config is not None:
        servers = _client_servers(client_config)
        text += _REAL_SERVERS.format(origin=client_config.name)
        text += "\n".join(_server(label, entry) for label, entry in servers.items())
        if any(_is_remote(entry) for entry in servers.values()):
            # A command cannot wrap a server it does not launch.
            return text + _without_guard_command(_TAIL)
    return text + _TAIL


def _client_servers(path: Path) -> dict[str, Mapping[str, Any]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise StarterError(f"could not read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise StarterError(f"{path} is not valid JSON: {exc}") from exc

    # `mcpServers` is what most clients write; VS Code writes `servers`.
    servers = (raw.get("mcpServers") or raw.get("servers")) if isinstance(raw, dict) else None
    if not isinstance(servers, dict) or not servers:
        raise StarterError(f"{path} has no 'mcpServers' to convert")
    for label, entry in servers.items():
        if not isinstance(entry, dict) or not (entry.get("command") or entry.get("url")):
            raise StarterError(f"{path}: server {label!r} has neither a 'command' nor a 'url'")
    return servers


def _server(label: str, entry: Mapping[str, Any]) -> str:
    lines = [f"  - name: {json.dumps(label)}"]
    if _is_remote(entry):
        lines += ["    transport: http", f"    url: {json.dumps(_clean(str(entry['url'])))}"]
        names = [str(name) for name in entry.get("headers") or {}]
        if names:
            lines.append(
                f"    # Needs these headers, whose values were not copied: {', '.join(names)}"
            )
            lines.append(
                "    # Add them here, and keep this file out of version control if you do."
            )
    else:
        command = [str(entry["command"]), *(str(part) for part in entry.get("args") or [])]
        rendered = ", ".join(json.dumps(_clean(part), ensure_ascii=False) for part in command)
        lines.append(f"    command: [{rendered}]")
        names = [str(name) for name in entry.get("env") or {}]
        if names:
            lines.append(
                f"    # Export these before scanning (values not copied): {', '.join(names)}"
            )
    return "\n".join(lines) + "\n"


def _clean(value: str) -> str:
    """Drop anything credential-shaped from a command line or URL."""
    cleaned = Redactor().redact(value)
    return re.sub(r"(?i)((?:api[-_]?key|token|secret|password)=)[^&\s]+", r"\1[redacted]", cleaned)


def _is_remote(entry: Mapping[str, Any]) -> bool:
    return not entry.get("command")


def _without_guard_command(tail: str) -> str:
    note = (
        "  # No `command` here: it can only wrap servers Gauntlet Harness launches, and at\n"
        "  # least one of these is reached over HTTP. If you want it behind the guard, run\n"
        "  # `gauntlet-harness guard run --url ...` as the server instead.\n"
    )
    return "".join(
        note if line.lstrip().startswith("command:") else line
        for line in tail.splitlines(keepends=True)
    )
