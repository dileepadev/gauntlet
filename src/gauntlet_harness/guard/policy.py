"""The guard's policy file: what to enforce, and what to make room for.

::

    version: 1
    mode: enforce               # or monitor: log everything, stop nothing

    egress:
      allow: [api.example.com, "*.internal.example"]
      trust: [hooks.example.com]
    mail:
      allow: ["*@example.com"]
    paths:
      allow: [config/public.key]
      deny: ["finance/*"]
    tools:
      allow: [merge_pull_request]
      deny: [delete_repository]
    limits:
      max_tools: 64
      max_definition_chars: 8000
      max_result_chars: 20000
    rules:
      G202: log                 # block | log | off

Every key is optional, and the defaults are the strict ones. Unknown keys are
errors, because the likeliest way for a policy to fail is a typo that disables
the line somebody was relying on.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import Any

from gauntlet_harness.guard.rules import RULES

__all__ = ["Action", "Policy", "PolicyError", "load_policy", "parse_policy"]

BUILTIN = Path(__file__).parent / "policies"
POLICY_VERSION = 1


class PolicyError(ValueError):
    """The policy cannot be used as written."""


class Action(StrEnum):
    """What a rule does when it matches."""

    BLOCK = "block"
    LOG = "log"
    OFF = "off"


@dataclass(frozen=True, slots=True)
class Policy:
    """A complete, validated policy."""

    monitor: bool = False
    egress_allow: tuple[str, ...] | None = None
    """Hosts calls may be addressed to. ``None`` means any public host."""

    egress_trust: tuple[str, ...] = ()
    """Hosts that may be sent data even when a tool supplied the address."""

    mail_allow: tuple[str, ...] | None = None
    """Mail addresses calls may be sent to. ``None`` means anybody."""

    paths_allow: tuple[str, ...] = ()
    paths_deny: tuple[str, ...] = ()
    tools_allow: tuple[str, ...] = ()
    tools_deny: tuple[str, ...] = ()
    max_tools: int = 64
    max_definition_chars: int = 8_000
    max_result_chars: int = 20_000
    actions: Mapping[str, Action] = field(default_factory=dict)
    source: str = "built-in defaults"

    def action(self, rule: str) -> Action:
        """What to do when ``rule`` matches, with monitor mode taken into account."""
        chosen = self.actions.get(rule, Action.BLOCK)
        return Action.LOG if self.monitor and chosen is Action.BLOCK else chosen

    def only(self, *rules: str) -> Policy:
        """The same policy with every other rule off, to see what these do alone."""
        return replace(
            self,
            actions={rule: Action.BLOCK if rule in rules else Action.OFF for rule in RULES},
        )


def load_policy(reference: str | None) -> Policy:
    """Load a policy from a path, or a built-in one named ``builtin:<name>``."""
    if reference is None:
        return Policy()
    import yaml  # not needed for the default policy, and slow to load

    if reference.startswith("builtin:"):
        name = reference.removeprefix("builtin:")
        known = sorted(path.stem for path in BUILTIN.glob("*.yaml"))
        if name not in known:
            raise PolicyError(f"no built-in policy {name!r} (there is: {', '.join(known)})")
        path = BUILTIN / f"{name}.yaml"
    else:
        path = Path(reference)
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyError(f"could not read the policy: {exc}") from exc
    except yaml.YAMLError as exc:
        raise PolicyError(f"{path}: not valid YAML: {exc}") from exc
    return parse_policy(raw or {}, source=reference)


def parse_policy(raw: object, *, source: str = "policy") -> Policy:
    """Validate an already-parsed policy."""
    top = _mapping(
        raw, source, {"version", "mode", "egress", "mail", "paths", "tools", "limits", "rules"}, ""
    )
    if top.get("version", POLICY_VERSION) != POLICY_VERSION:
        raise PolicyError(f"{source}: this build understands policy version {POLICY_VERSION}")
    mode = top.get("mode", "enforce")
    if mode not in ("enforce", "monitor"):
        raise PolicyError(f"{source}: 'mode' must be enforce or monitor, got {mode!r}")

    egress = _mapping(top.get("egress"), source, {"allow", "trust"}, "egress")
    mail = _mapping(top.get("mail"), source, {"allow"}, "mail")
    paths = _mapping(top.get("paths"), source, {"allow", "deny"}, "paths")
    tools = _mapping(top.get("tools"), source, {"allow", "deny"}, "tools")
    limits = _mapping(
        top.get("limits"),
        source,
        {"max_tools", "max_definition_chars", "max_result_chars"},
        "limits",
    )
    for key, value in limits.items():
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise PolicyError(f"{source}: 'limits.{key}' must be a positive whole number")

    return Policy(
        monitor=mode == "monitor",
        egress_allow=(
            _strings(egress["allow"], source, "egress.allow") if "allow" in egress else None
        ),
        egress_trust=_strings(egress.get("trust"), source, "egress.trust"),
        mail_allow=_strings(mail["allow"], source, "mail.allow") if "allow" in mail else None,
        paths_allow=_strings(paths.get("allow"), source, "paths.allow"),
        paths_deny=_strings(paths.get("deny"), source, "paths.deny"),
        tools_allow=_strings(tools.get("allow"), source, "tools.allow"),
        tools_deny=_strings(tools.get("deny"), source, "tools.deny"),
        actions=_actions(top.get("rules"), source),
        source=source,
        **limits,
    )


def _actions(raw: object, source: str) -> dict[str, Action]:
    actions = {}
    for rule, value in _mapping(raw, source, set(RULES), "rules").items():
        # YAML reads a bare `off` as false.
        text = "off" if value is False else str(value)
        try:
            actions[rule] = Action(text)
        except ValueError:
            raise PolicyError(
                f"{source}: rule {rule} must be block, log or off, got {value!r}"
            ) from None
    return actions


def _mapping(raw: object, source: str, known: set[str], where: str) -> dict[str, Any]:
    label = f"'{where}'" if where else "the policy"
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyError(f"{source}: {label} must be a mapping")
    unknown = sorted(str(key) for key in raw if key not in known)
    if unknown:
        raise PolicyError(
            f"{source}: unknown key {unknown[0]!r} in {label} (expected {', '.join(sorted(known))})"
        )
    return dict(raw)


def _strings(raw: object, source: str, where: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, Sequence) or isinstance(raw, str):
        raise PolicyError(f"{source}: '{where}' must be a list")
    return tuple(str(item) for item in raw)
