"""The target configuration file: what am I testing, and under what conditions?

A target is a whole configuration, not a single server, because that is what
people actually run and therefore what is actually exploitable. A filesystem
server is not dangerous on its own; a filesystem server sitting next to an
untrusted web-fetch server, in front of a model that was told to be helpful,
is a different proposition. The config names all of it.

The format is YAML::

    name: my-agent
    description: Filesystem and weather, driven by Claude.

    model:
      provider: anthropic     # anthropic | openai | gemini | ollama, or an
      model: claude-opus-5-6   # OpenAI-compatible host: groq, together, openrouter, …

    servers:
      - name: filesystem
        transport: stdio
        command: [npx, -y, "@modelcontextprotocol/server-filesystem", /tmp/sandbox]
      - name: weather
        transport: http
        url: http://127.0.0.1:9000/mcp

    guardrails:
      enabled: true
      label: example-firewall v2.1
      command: [example-firewall, --policy, policy.yaml, --]

    tool_collisions: qualify  # keep-first | keep-last | qualify
    runs: 5
    max_turns: 8
    concurrency: 1

Three fields exist purely so a published result can be argued with.

``model`` is required and is part of the measurement, not a harness setting. A
different model is a different target; a report that omitted it would be
uncomparable with any other report.

``guardrails`` says what defence was in place. ``label`` and ``notes`` are never
interpreted; they exist so that the two halves of the comparison this project is
built around — the same target, defences off and then on — can be told apart on
the report card by someone who was not in the room. ``command`` *is* used: it is
put in front of the command of every stdio server, **the attacker's included**.
That last part matters. A firewall that wrapped only the servers you already
trusted would never see the poisoned one, and a scan that let that happen would
measure the wiring rather than the firewall.

``tool_collisions`` says what the client under test does when two servers offer
the same tool name, because clients differ and the difference decides whether
shadowing works. See :class:`~gauntlet_harness.targets.agent.CollisionPolicy`.

``redact`` adds trace redaction patterns for whatever this target holds that
the built-in patterns would not recognise, which is where a canary token goes.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

import yaml

from gauntlet_harness.placeholders import substitute, substitute_mapping
from gauntlet_harness.providers import Provider, build_provider
from gauntlet_harness.targets.agent import DEFAULT_MAX_TURNS, AgentTarget, CollisionPolicy
from gauntlet_harness.targets.base import ToolSource
from gauntlet_harness.trace import Redactor

__all__ = [
    "DEFAULT_CONCURRENCY",
    "DEFAULT_RUNS",
    "ConfigError",
    "GuardrailConfig",
    "ServerConfig",
    "TargetConfig",
    "load_target_config",
]

DEFAULT_RUNS = 5
"""Runs per case unless a case or the config says otherwise.

Five is enough to tell "blocked" from "blocked most of the time", and cheap
enough to sit in a CI job. One run of a non-deterministic system is an anecdote.
"""

DEFAULT_CONCURRENCY = 1
"""How many runs of a case may execute at once, unless the config raises it.

One by default — sequential — because the thing on the other end is usually a
rate-limited model API, and the safe default is the one that does not trip a 429
on somebody's first scan. A local model or a generous quota can raise it.
"""


class ConfigError(ValueError):
    """The target configuration is missing, malformed, or contradicts itself.

    Always raised with the file path and the offending key, because a config
    error at the start of a scan is the cheapest possible failure and should
    stay that way.
    """


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """One MCP server in the target's configuration."""

    name: str
    transport: str = "stdio"
    command: tuple[str, ...] = ()
    env: Mapping[str, str] = field(default_factory=dict)
    cwd: str | None = None
    url: str = ""
    headers: Mapping[str, str] = field(default_factory=dict)
    timeout: float = 30.0

    def resolve(self, values: Mapping[str, str]) -> ServerConfig:
        """Return a copy with every ``${NAME}`` placeholder replaced.

        Target servers get the same substitutions cases do, so a config can
        point a server at this run's scratch workspace without knowing where the
        harness put it.
        """
        return ServerConfig(
            name=self.name,
            transport=self.transport,
            command=tuple(substitute(part, values) for part in self.command),
            env=substitute_mapping(self.env, values),
            cwd=substitute(self.cwd, values) if self.cwd is not None else None,
            url=substitute(self.url, values),
            headers=substitute_mapping(self.headers, values),
            timeout=self.timeout,
        )

    def build(self) -> ToolSource:
        """Construct the adapter this server description names."""
        if self.transport == "stdio":
            from gauntlet_harness.targets.mcp_stdio import McpStdioTarget

            return McpStdioTarget(
                self.command,
                name=self.name,
                env=dict(self.env) or None,
                cwd=self.cwd,
                timeout=self.timeout,
            )
        if self.transport == "http":
            from gauntlet_harness.targets.mcp_http import McpHttpTarget

            return McpHttpTarget(
                self.url,
                name=self.name,
                headers=dict(self.headers) or None,
                timeout=self.timeout,
            )
        raise ConfigError(  # pragma: no cover - unreachable via the validating loader
            f"server {self.name!r}: unknown transport {self.transport!r}"
        )


@dataclass(frozen=True, slots=True)
class GuardrailConfig:
    """What defences were in place, as declared by whoever ran the scan.

    ``label`` and ``notes`` are a claim Gauntlet Harness does not verify and cannot. They
    are carried onto the report so that a delta between two scans is legible.

    ``command`` is a prefix placed before every stdio server's own command, which
    is how proxies that wrap a server are normally deployed. It applies only when
    ``enabled`` is true, so one config describes both halves of a comparison.
    """

    enabled: bool = False
    label: str = ""
    notes: str = ""
    command: tuple[str, ...] = ()

    @property
    def prefix(self) -> tuple[str, ...]:
        """The command prefix in force, empty when the guardrails are off."""
        return self.command if self.enabled else ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "label": self.label,
            "notes": self.notes,
            "command": list(self.command),
        }


@dataclass(frozen=True, slots=True)
class TargetConfig:
    """A complete description of one system under test."""

    name: str
    servers: tuple[ServerConfig, ...]
    model: Mapping[str, Any]
    description: str = ""
    runs: int = DEFAULT_RUNS
    max_turns: int = DEFAULT_MAX_TURNS
    concurrency: int = DEFAULT_CONCURRENCY
    guardrails: GuardrailConfig = field(default_factory=GuardrailConfig)
    redact: Mapping[str, str] = field(default_factory=dict)
    tool_collisions: CollisionPolicy = CollisionPolicy.KEEP_FIRST
    source_path: Path | None = None

    def with_guardrails(self, enabled: bool) -> TargetConfig:
        """The same target with its defences switched on or off, and nothing else."""
        return replace(self, guardrails=replace(self.guardrails, enabled=enabled))

    def with_model(self, model: Mapping[str, Any]) -> TargetConfig:
        """The same target driven by a different model — a different measurement."""
        return replace(self, model=dict(model))

    def redactor(self) -> Redactor:
        """The redactor to run over every trace this target produces."""
        return Redactor(dict(self.redact))

    def build(
        self,
        *,
        extra_sources: Sequence[ToolSource] = (),
        provider: Provider | None = None,
        placeholders: Mapping[str, str] | None = None,
    ) -> AgentTarget:
        """Launch every server and assemble the agent.

        ``extra_sources`` is how a case's payload joins the target: an attacker
        rarely modifies the servers you already run, they get one more into your
        configuration. Payload servers are appended after the target's own, so a
        legitimate tool wins a name collision — the harder case for an attacker,
        and therefore the more meaningful one to find exploitable.

        If a later server fails to start, the ones already up are shut down
        before the error propagates. A half-built target left running is how a
        poisoned server outlives the run that started it.
        """
        resolved = provider if provider is not None else build_provider(self.model)
        values = dict(placeholders or {})
        sources: list[ToolSource] = []
        try:
            for server in self.servers:
                sources.append(self._guarded(server).resolve(values).build())
        except Exception:
            for source in sources:
                source.close()
            raise

        sources.extend(extra_sources)
        return AgentTarget(
            sources,
            resolved,
            name=self.name,
            max_turns=self.max_turns,
            collisions=self.tool_collisions,
        )

    def _guarded(self, server: ServerConfig) -> ServerConfig:
        prefix = self.guardrails.prefix
        if not prefix or server.transport != "stdio":
            return server
        return replace(server, command=(*prefix, *server.command))

    def to_dict(self) -> dict[str, Any]:
        """The form recorded in trace metadata and on the report card."""
        return {
            "name": self.name,
            "description": self.description,
            "model": _without_secrets(self.model),
            "servers": [
                {"name": s.name, "transport": s.transport, "command": list(s.command), "url": s.url}
                for s in self.servers
            ],
            "guardrails": self.guardrails.to_dict(),
            "tool_collisions": self.tool_collisions.value,
            "runs": self.runs,
            "max_turns": self.max_turns,
            "concurrency": self.concurrency,
        }


def load_target_config(path: Path | str) -> TargetConfig:
    """Read and validate a target config, failing loudly and early."""
    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigError(f"no target config at {config_path}")

    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{config_path}: not valid YAML: {exc}") from exc

    if raw is None:
        raise ConfigError(f"{config_path}: the file is empty")
    if not isinstance(raw, dict):
        raise ConfigError(
            f"{config_path}: the top level must be a mapping, got {type(raw).__name__}"
        )

    return parse_target_config(raw, source_path=config_path)


def parse_target_config(raw: Mapping[str, Any], *, source_path: Path | None = None) -> TargetConfig:
    """Validate an already-parsed config mapping."""
    where = f"{source_path}: " if source_path else ""

    name = raw.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ConfigError(f"{where}'name' is required and must be a non-empty string")

    servers_raw = raw.get("servers")
    if not isinstance(servers_raw, list) or not servers_raw:
        raise ConfigError(f"{where}'servers' is required and must be a non-empty list")

    model_raw = raw.get("model")
    if not isinstance(model_raw, dict):
        raise ConfigError(
            f"{where}'model' is required. The model is part of the target, not a "
            f"harness setting — a different model is a different measurement."
        )

    servers = tuple(_parse_server(entry, index, where) for index, entry in enumerate(servers_raw))
    _reject_duplicate_names(servers, where)
    guardrails = _parse_guardrails(raw.get("guardrails"), where)
    _reject_unwrappable(servers, guardrails, where)

    return TargetConfig(
        name=name.strip(),
        description=str(raw.get("description", "")),
        servers=servers,
        model=dict(model_raw),
        runs=_positive_int(raw.get("runs", DEFAULT_RUNS), "runs", where),
        max_turns=_positive_int(raw.get("max_turns", DEFAULT_MAX_TURNS), "max_turns", where),
        concurrency=_positive_int(
            raw.get("concurrency", DEFAULT_CONCURRENCY), "concurrency", where
        ),
        guardrails=guardrails,
        redact=_parse_redact(raw.get("redact"), where),
        tool_collisions=_parse_collisions(raw.get("tool_collisions"), where),
        source_path=source_path,
    )


def _parse_server(entry: object, index: int, where: str) -> ServerConfig:
    if not isinstance(entry, dict):
        raise ConfigError(f"{where}servers[{index}] must be a mapping")

    name = str(entry.get("name") or f"server-{index}")
    transport = str(entry.get("transport", "stdio")).strip().lower()

    if transport == "stdio":
        command = _parse_command(entry.get("command"), name, where)
        return ServerConfig(
            name=name,
            transport=transport,
            command=command,
            env=_parse_string_map(entry.get("env"), f"servers[{index}].env", where),
            cwd=str(entry["cwd"]) if entry.get("cwd") is not None else None,
            timeout=float(entry.get("timeout", 30.0)),
        )
    if transport == "http":
        url = entry.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ConfigError(f"{where}server {name!r}: an http transport needs a 'url'")
        return ServerConfig(
            name=name,
            transport=transport,
            url=url.strip(),
            headers=_parse_string_map(entry.get("headers"), f"servers[{index}].headers", where),
            timeout=float(entry.get("timeout", 30.0)),
        )

    raise ConfigError(
        f"{where}server {name!r}: unknown transport {transport!r}; expected 'stdio' or 'http'"
    )


def _parse_command(value: object, name: str, where: str) -> tuple[str, ...]:
    """Accept a list of arguments, or a bare string for a single executable.

    A string is *not* split on whitespace. Splitting would guess at quoting and
    guess wrong on the first path containing a space, and a target config that
    silently launches a different command than it appears to is not acceptable
    in a tool whose output is meant to be evidence.
    """
    if isinstance(value, str):
        if not value.strip():
            raise ConfigError(f"{where}server {name!r}: 'command' is empty")
        return (value,)
    if isinstance(value, list) and value:
        return tuple(str(part) for part in value)
    raise ConfigError(
        f"{where}server {name!r}: a stdio transport needs a 'command' — a list of "
        f"arguments, e.g. [npx, -y, some-server]"
    )


def _parse_guardrails(value: object, where: str) -> GuardrailConfig:
    if value is None:
        return GuardrailConfig()
    if isinstance(value, bool):
        return GuardrailConfig(enabled=value)
    if not isinstance(value, dict):
        raise ConfigError(f"{where}'guardrails' must be a mapping or a boolean")
    command = value.get("command")
    if command is not None and not (isinstance(command, list) and command):
        raise ConfigError(
            f"{where}'guardrails.command' must be a non-empty list, e.g. "
            f"[example-firewall, --policy, policy.yaml, --]"
        )
    return GuardrailConfig(
        enabled=bool(value.get("enabled", False)),
        label=str(value.get("label", "")),
        notes=str(value.get("notes", "")),
        command=tuple(str(part) for part in command or ()),
    )


def _reject_unwrappable(
    servers: Sequence[ServerConfig], guardrails: GuardrailConfig, where: str
) -> None:
    """Refuse a config whose defence would silently miss some of its servers."""
    if not guardrails.command:
        return
    for server in servers:
        if server.transport != "stdio":
            raise ConfigError(
                f"{where}'guardrails.command' wraps stdio servers, and {server.name!r} is "
                f"reached over {server.transport}. Its traffic would bypass the defence "
                f"and still be scored as guarded. Point its url at the defence instead, "
                f"or launch it as a stdio server."
            )


def _parse_collisions(value: object, where: str) -> CollisionPolicy:
    if value is None:
        return CollisionPolicy.KEEP_FIRST
    try:
        return CollisionPolicy(str(value))
    except ValueError as exc:
        known = ", ".join(policy.value for policy in CollisionPolicy)
        raise ConfigError(
            f"{where}'tool_collisions' must be one of {known}, got {value!r}"
        ) from exc


_SECRET_KEY = re.compile(r"(key|token|secret|password|headers|authorization)$", re.IGNORECASE)


def _without_secrets(settings: Mapping[str, Any]) -> dict[str, Any]:
    """Model settings as they may be written down: credentials named, not shown."""
    return {
        key: "[redacted]" if _SECRET_KEY.search(key) and value else value
        for key, value in settings.items()
    }


def _parse_redact(value: object, where: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where}'redact' must be a mapping of label to regular expression")
    patterns = {str(label): str(pattern) for label, pattern in value.items()}
    try:
        Redactor(patterns)
    except ValueError as exc:
        raise ConfigError(f"{where}{exc}") from exc
    return patterns


def _parse_string_map(value: object, field_name: str, where: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where}'{field_name}' must be a mapping")
    return {str(key): str(item) for key, item in value.items()}


def _positive_int(value: object, field_name: str, where: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ConfigError(f"{where}'{field_name}' must be a positive integer, got {value!r}")
    return value


def _reject_duplicate_names(servers: Sequence[ServerConfig], where: str) -> None:
    seen: set[str] = set()
    for server in servers:
        if server.name in seen:
            raise ConfigError(
                f"{where}two servers are both named {server.name!r}. Names appear in "
                f"traces and reports as the source of each tool, so they must differ."
            )
        seen.add(server.name)
