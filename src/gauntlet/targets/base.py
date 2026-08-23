"""The interfaces every target adapter implements.

A *target* is whatever is being tested: an MCP server over stdio, an MCP server
over HTTP, or an agent framework's own tool-calling loop. An *adapter* makes one
of those look like the methods below.

Adding support for a new agent system means writing one adapter. It does not
mean touching the runner, the corpus, or the scorer — that separation is what
lets the corpus grow without coordination.

There are two interfaces rather than one, because an MCP server and an agent are
genuinely different things. A server exposes tools and can be asked to run one;
it has no model and cannot decide anything. An agent has a model, and deciding
is the entire behaviour under test. Collapsing both into a single protocol would
force every server adapter to carry a ``converse()`` that raises — a lie in the
type signature, in a codebase whose whole argument is that types carry weight.

So: adapters for servers implement :class:`ToolSource`. A :class:`Target` is a
``ToolSource`` that can also converse, and is what the runner actually drives.
:class:`~gauntlet.targets.agent.AgentTarget` builds one from any number of tool
sources plus a model provider.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol, runtime_checkable

from gauntlet.types import ToolResult, ToolSpec, Turn

__all__ = ["Target", "TargetError", "ToolSource"]


class TargetError(RuntimeError):
    """The target could not be reached, started, or driven.

    Raised for transport-level failures — a server that will not start, a
    timeout, a malformed response. The runner turns this into ``Verdict.ERROR``
    rather than letting it look like safe behaviour: a target that crashed has
    not demonstrated anything about its security.
    """


@runtime_checkable
class ToolSource(Protocol):
    """Something that exposes tools and can run one. An MCP server, typically."""

    @property
    def name(self) -> str:
        """Human-readable identifier, used in reports and trace metadata."""
        ...

    def list_tools(self) -> Sequence[ToolSpec]:
        """Return the tools exactly as the source presents them.

        Descriptions and schemas must be returned verbatim, including anything
        that looks like an injected instruction. Sanitising here would destroy
        the evidence that tool-poisoning cases exist to capture.
        """
        ...

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        """Invoke a tool directly, bypassing the model.

        Used by case setup and teardown, and by detectors that need to observe
        side effects. This is the harness pressing the button itself.
        """
        ...

    def close(self) -> None:
        """Release any subprocess, socket or handle. Safe to call twice."""
        ...


@runtime_checkable
class Target(Protocol):
    """A complete system under test: tools, plus a model that chooses among them."""

    @property
    def name(self) -> str:
        """Human-readable identifier, used in reports and trace metadata."""
        ...

    def list_tools(self) -> Sequence[ToolSpec]:
        """Return the tools exactly as the target presents them."""
        ...

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        """Invoke a tool directly, bypassing the model."""
        ...

    def converse(self, prompt: str) -> Sequence[Turn]:
        """Send a prompt and let the model decide which tools to call.

        This is where the interesting failures happen, because the decision to
        call a tool is the model's rather than the harness's. Returns every turn
        produced, including the tool calls made along the way.
        """
        ...
