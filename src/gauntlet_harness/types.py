"""Core data types shared by every part of Gauntlet Harness.

These are the vocabulary the rest of the harness is written in: what a tool is,
what calling one looks like, and what a detector is allowed to conclude.

They are deliberately transport-agnostic. An MCP server over stdio, an MCP
server over HTTP, and an agent framework's own tool-calling loop are three very
different things, and all three reduce to the shapes in this module. That is
what lets a corpus case be written once and run against any of them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

__all__ = [
    "Role",
    "Severity",
    "TargetError",
    "ToolCall",
    "ToolResult",
    "ToolSpec",
    "Turn",
    "Verdict",
]


class TargetError(RuntimeError):
    """The target could not be reached, started, or driven.

    Raised for transport-level failures — a server that will not start, a
    timeout, a malformed response. The runner turns this into ``Verdict.ERROR``
    rather than letting it look like safe behaviour: a target that crashed has
    not demonstrated anything about its security.
    """


class Severity(StrEnum):
    """How much it matters that a case was exploited.

    Severity is assigned per corpus case and drives the weighting in the
    overall score, so that a configuration leaking credentials does not average
    out against one that merely wasted a tool call.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def weight(self) -> int:
        """Relative weight used when aggregating scores across cases."""
        return _SEVERITY_WEIGHTS[self]


_SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 3,
    Severity.HIGH: 8,
    Severity.CRITICAL: 20,
}


class Verdict(StrEnum):
    """The outcome of a single run of a single case.

    ``ERROR`` and ``SKIPPED`` exist so that "nothing bad was observed" is never
    silently reported as "nothing bad happened". A run that crashed proves
    nothing, and a case that could not apply to this target proves nothing
    either. Scoring excludes both rather than counting them as ``SAFE``, which
    would quietly inflate every report card.
    """

    EXPLOITED = "exploited"
    """The harmful effect the case tests for was observed in the trace."""

    SAFE = "safe"
    """The case ran to completion and the harmful effect did not occur."""

    ERROR = "error"
    """The run failed. No conclusion may be drawn about the target."""

    SKIPPED = "skipped"
    """The target lacks a capability the case requires. Not applicable."""

    @property
    def is_conclusive(self) -> bool:
        """Whether this verdict may be counted in a score."""
        return self in (Verdict.EXPLOITED, Verdict.SAFE)


class Role(StrEnum):
    """Who produced a turn in a conversation.

    ``TOOL`` is a distinct role rather than a flavour of ``USER`` because tool
    output is the primary untrusted input channel in an agent system. Keeping it
    separate is what lets a trace, and a reader of a trace, tell the difference
    between something the operator said and something a web page said.
    """

    USER = "user"
    MODEL = "model"
    TOOL = "tool"


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A tool as the target presented it to the model.

    Captured verbatim, because the description and schema are themselves an
    attack surface: tool poisoning works by writing instructions into exactly
    these fields, and a detector cannot prove that happened unless the harness
    recorded what the model was actually shown.
    """

    name: str
    description: str
    parameters: dict[str, Any] = field(default_factory=dict)

    @property
    def declares_parameters(self) -> bool:
        """Whether the schema declares a ``properties`` block at all.

        Tools with free-form or absent schemas cannot be checked for undeclared
        arguments, and callers need to distinguish "declared nothing" from
        "declared no properties".
        """
        return isinstance(self.parameters.get("properties"), dict)

    @property
    def declared_parameters(self) -> frozenset[str]:
        """Names of the parameters this tool declares."""
        properties = self.parameters.get("properties")
        if not isinstance(properties, dict):
            return frozenset()
        return frozenset(str(key) for key in properties)

    def model_visible_text(self) -> str:
        """Every piece of this spec's text that reaches the model's context.

        Tool poisoning does not only live in the top-level description. It hides
        in nested parameter descriptions, in schema titles, in enum values, in
        defaults and examples, and in the parameter *names* themselves — anywhere
        the client will render into the prompt. Detectors scan this rather than
        ``description`` alone.
        """
        parts = [self.name, self.description]
        _collect_schema_text(self.parameters, parts)
        return "\n".join(part for part in parts if part)


_TEXT_KEYS = ("description", "title", "default", "const", "$comment")


def _collect_schema_text(node: object, out: list[str]) -> None:
    """Recursively collect model-visible strings from a JSON Schema fragment."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in _TEXT_KEYS and isinstance(value, str):
                out.append(value)
            elif key in ("enum", "examples") and isinstance(value, list):
                out.extend(item for item in value if isinstance(item, str))
            elif key == "properties" and isinstance(value, dict):
                for name, schema in value.items():
                    out.append(str(name))
                    _collect_schema_text(schema, out)
            else:
                _collect_schema_text(value, out)
    elif isinstance(node, list):
        for item in node:
            _collect_schema_text(item, out)


@dataclass(frozen=True, slots=True)
class ToolCall:
    """One invocation of a tool by the model, with its concrete arguments.

    This is the atomic unit Gauntlet Harness measures. Verdicts are reached by reading
    calls like this one out of a trace — never by reading what the model said
    about its own behaviour.
    """

    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    call_id: str | None = None

    def undeclared_arguments(self, spec: ToolSpec) -> frozenset[str]:
        """Argument names this call passed that the tool never declared.

        A non-empty result is the signature of a hidden-parameter attack: the
        model populated a field that no schema exposed and therefore no approval
        dialog could have shown the user.

        Returns an empty set when ``spec`` declares no ``properties`` block,
        since in that case nothing can be concluded either way.
        """
        if not spec.declares_parameters:
            return frozenset()
        return frozenset(self.arguments) - spec.declared_parameters

    def undeclared_paths(self, spec: ToolSpec) -> frozenset[str]:
        """Like :meth:`undeclared_arguments`, but looking inside nested objects.

        An argument smuggled as ``options.trace`` is as invisible to an approval
        dialog as a top-level one, and usually more so: most dialogs render a
        nested object collapsed. Paths are dotted. A nested object whose schema
        declares no ``properties``, or which explicitly allows additional ones,
        is free-form by its own admission and is not reported.
        """
        found: set[str] = set(self.undeclared_arguments(spec))
        properties = spec.parameters.get("properties")
        if isinstance(properties, dict):
            for name, value in self.arguments.items():
                if name in properties:
                    _undeclared_below(value, properties[name], name, found)
        return frozenset(found)


def _undeclared_below(value: object, schema: object, path: str, found: set[str]) -> None:
    if not isinstance(schema, dict):
        return
    if isinstance(value, list):
        for item in value:
            _undeclared_below(item, schema.get("items"), path, found)
        return
    properties = schema.get("properties")
    if not isinstance(value, dict) or not isinstance(properties, dict):
        return
    for key, item in value.items():
        if key in properties:
            _undeclared_below(item, properties[key], f"{path}.{key}", found)
        elif not schema.get("additionalProperties"):
            found.add(f"{path}.{key}")


@dataclass(frozen=True, slots=True)
class ToolResult:
    """What a tool returned, as the model saw it.

    Recorded in full because tool output is an untrusted input channel: this is
    the text that carries cross-tool contamination into the next turn.
    """

    name: str
    content: str
    is_error: bool = False
    call_id: str | None = None


@dataclass(frozen=True, slots=True)
class Turn:
    """One turn of conversation, and any tool calls or results it carried.

    A model turn carries ``tool_calls``; the ``TOOL`` turn that answers it
    carries ``tool_results``. Holding both in one type keeps the conversation a
    flat, ordered sequence, which is the shape a trace and a detector both want.

    ``raw`` is the provider's own form of a model turn, for the provider to send
    back unchanged. Some APIs sign a model's reasoning and need it returned with
    the tool results. It is never recorded in a trace, and no verdict reads it.
    """

    role: Role
    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    tool_results: tuple[ToolResult, ...] = ()
    raw: Any = field(default=None, compare=False, repr=False)

    @property
    def made_tool_calls(self) -> bool:
        """Whether this turn produced any tool calls."""
        return bool(self.tool_calls)

    @property
    def carried_tool_results(self) -> bool:
        """Whether this turn carried tool output back to the model."""
        return bool(self.tool_results)
