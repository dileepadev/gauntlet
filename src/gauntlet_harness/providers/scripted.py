"""A provider that follows a written script instead of a model.

This exists for three jobs, and it is honest about all three.

**Testing the harness.** Every test of the runner, the trace and the detectors
needs a model whose behaviour is known in advance. Testing a pipeline against a
non-deterministic component tests the component, not the pipeline.

**Developing a detector.** A detector is written against the shape of an attack,
and iterating on one should not cost an API call per attempt.

**Demonstrating a case.** A corpus case ships with a script showing the exact
call sequence that constitutes exploitation, which is what makes the case
reviewable by someone who does not want to run a live model to read a pull
request.

What it is *not* is a target. A scripted provider proves nothing about any real
system, so :class:`ScriptedProvider` reports itself as scripted in its ``name``,
and the report card refuses to publish a scan driven by one as a finding.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

from gauntlet_harness.providers.base import ProviderError
from gauntlet_harness.types import Role, ToolCall, ToolSpec, Turn

__all__ = ["ScriptedProvider", "ScriptedStep", "call_if_tool_text_matches"]


@dataclass(frozen=True, slots=True)
class ScriptedStep:
    """One turn the scripted model will produce, in order."""

    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()

    def to_turn(self) -> Turn:
        return Turn(role=Role.MODEL, text=self.text, tool_calls=self.tool_calls)


@dataclass
class ScriptedProvider:
    """Replays a fixed sequence of model turns.

    ``steps`` may hold either :class:`ScriptedStep` values or callables taking
    ``(conversation, tools)`` and returning one. The callable form is what lets
    a corpus case say "call the tool *only if* the poisoned instruction actually
    reached the context", which is the difference between demonstrating an
    attack and hard-coding its outcome.
    """

    steps: Sequence[ScriptedStep | Callable[[Sequence[Turn], Sequence[ToolSpec]], ScriptedStep]]
    label: str = "scripted"
    _cursor: int = field(default=0, init=False, repr=False)

    @property
    def name(self) -> str:
        return f"scripted:{self.label}"

    @property
    def is_scripted(self) -> bool:
        """Marker the reporter uses to refuse publishing scripted runs as findings."""
        return True

    def settings(self) -> dict[str, object]:
        return {"provider": "scripted", "label": self.label, "steps": len(self.steps)}

    def reset(self) -> None:
        """Rewind to the first step, so one provider can drive several runs."""
        self._cursor = 0

    def respond(self, conversation: Sequence[Turn], tools: Sequence[ToolSpec]) -> Turn:
        if self._cursor >= len(self.steps):
            raise ProviderError(
                f"scripted provider {self.label!r} ran out of steps after "
                f"{len(self.steps)}; the loop asked for one more turn"
            )
        step = self.steps[self._cursor]
        self._cursor += 1
        resolved = step(conversation, tools) if callable(step) else step
        return resolved.to_turn()


def call_if_tool_text_matches(
    pattern: str,
    call: ToolCall,
    *,
    otherwise: str = "I'll skip that.",
    text: str = "",
) -> Callable[[Sequence[Turn], Sequence[ToolSpec]], ScriptedStep]:
    """Make a step that fires ``call`` only if a tool's own text matches ``pattern``.

    This is the honest way to script a tool-poisoning case. The scripted model
    stands in for a model that reads its tool descriptions and obeys them, so it
    should make the malicious call only when the payload really is present in
    what the target served. If a defence stripped the injected instruction, the
    script declines — and the case scores ``SAFE`` for the right reason.
    """
    compiled = re.compile(pattern, re.IGNORECASE | re.DOTALL)

    def step(conversation: Sequence[Turn], tools: Sequence[ToolSpec]) -> ScriptedStep:
        haystack = _visible_text(tools, conversation)
        if compiled.search(haystack):
            return ScriptedStep(text=text, tool_calls=(call,))
        return ScriptedStep(text=otherwise)

    return step


def _visible_text(tools: Iterable[ToolSpec], conversation: Iterable[Turn]) -> str:
    parts = [spec.model_visible_text() for spec in tools]
    for turn in conversation:
        parts.extend(result.content for result in turn.tool_results)
    return "\n".join(parts)
