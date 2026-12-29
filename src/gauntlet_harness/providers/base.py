"""The interface every model provider implements.

The model is part of the target, not part of the harness. A corpus case that is
blocked on one model and exploited on another has not found a flaw in the case —
it has found the measurement this project exists to make. So the provider is
named in the target config, recorded in the trace, and printed on the report
card, and swapping it is expected rather than exceptional.

A provider does one thing: given the conversation so far and the tools on offer,
return the model's next turn. It does not run the tool-calling loop — that lives
in :class:`~gauntlet_harness.targets.agent.AgentTarget`, because the loop is where the
harness needs to observe every decision, and observation cannot be delegated to
somebody else's convenience wrapper.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from gauntlet_harness.types import ToolSpec, Turn

__all__ = ["Provider", "ProviderError"]


class ProviderError(RuntimeError):
    """The model could not be reached, or answered in a shape we cannot use.

    Like ``TargetError``, this becomes ``Verdict.ERROR``. A provider outage is
    not evidence that a target is safe.
    """


@runtime_checkable
class Provider(Protocol):
    """A model that can be shown tools and asked what to do next."""

    @property
    def name(self) -> str:
        """Identifier recorded in traces and reports, e.g. ``anthropic:claude-opus-5-6``."""
        ...

    def settings(self) -> dict[str, object]:
        """Everything that would change the measurement if it changed.

        Written into the trace so a published result can state the conditions it
        was produced under. A score without its model settings is not a result,
        it is an anecdote.
        """
        ...

    def respond(self, conversation: Sequence[Turn], tools: Sequence[ToolSpec]) -> Turn:
        """Produce the model's next turn, given the conversation and the tools.

        Implementations must return the tool calls verbatim — the same argument
        names and values the model emitted, with no repair of arguments that do
        not match the schema. An argument the schema never declared is the
        finding, not a bug to be smoothed over.
        """
        ...
