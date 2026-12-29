"""Pins: which tool definitions somebody actually read and approved.

A pin is a hash of the whole definition as the server sent it: name, description,
schema, annotations, and anything else in there. Hashing only the description
would miss a parameter added to the schema, and hashing only the parts this
version of the guard knows about would miss whatever the protocol adds next.

Pins are written by ``gauntlet-harness guard pin``, reviewed and committed like a lock
file. Without them the guard trusts the first listing of each session, which
catches a server that changes while you are using it and not one that changed
overnight.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

__all__ = ["PinError", "definition_digest", "read_pins", "write_pins"]

PINS_VERSION = 1


class PinError(ValueError):
    """The pins file cannot be used."""


def definition_digest(definition: Mapping[str, Any]) -> str:
    """A hash of a tool definition that does not depend on key order."""
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()


def read_pins(path: Path, server: str) -> dict[str, str]:
    """The approved definitions for one server, as ``{tool: digest}``."""
    servers = _load(path)
    if server not in servers:
        raise PinError(
            f"{path} has no pins for a server named {server!r} (it has: "
            f"{', '.join(sorted(servers)) or 'none'}). Pin it first, or check --name."
        )
    return servers[server]


def write_pins(path: Path, server: str, tools: Mapping[str, str]) -> dict[str, str]:
    """Record a server's definitions, returning the ones they replace."""
    servers = _load(path) if path.is_file() else {}
    previous = servers.get(server, {})
    servers[server] = dict(sorted(tools.items()))
    document = {"version": PINS_VERSION, "servers": dict(sorted(servers.items()))}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return previous


def _load(path: Path) -> dict[str, dict[str, str]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PinError(f"could not read the pins: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise PinError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict) or raw.get("version") != PINS_VERSION:
        raise PinError(f"{path} is not a version {PINS_VERSION} pins file")
    servers = raw.get("servers")
    if not isinstance(servers, dict):
        raise PinError(f"{path} has no 'servers'")
    return {
        str(name): {str(k): str(v) for k, v in tools.items()} for name, tools in servers.items()
    }
