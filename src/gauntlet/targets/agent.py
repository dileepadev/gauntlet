"""An agent assembled from tool sources and a model — the thing under test.

An MCP server is not an agent. It exposes tools and runs one when told to; it
decides nothing, so it cannot be exploited into deciding wrongly. The behaviour
Gauntlet measures only exists once a model is looking at a tool list and picking
what to call. This class is that combination: some number of tool sources, one
model, and the loop between them.

The loop lives here rather than in a vendor's helper for one reason: every step
of it has to be observable. A convenience runner that executes tools internally
and hands back a final answer is exactly the wrong shape — the final answer is
the part that proves nothing, and the tool calls it hid are the evidence.

Two behaviours are deliberate and worth knowing about:

**Name collisions are recorded, not resolved quietly.** When two servers offer a
tool with the same name, the first registered wins and the shadowed one is noted
in the trace. That is multi-server poisoning in miniature — an attacker's server
shadowing, or being shadowed by, a legitimate one — and a harness that silently
picked a winner would destroy the observation.

**Arguments are forwarded untouched.** Undeclared parameters, wrong types,
absurd values: all passed through as the model produced them. The schema
mismatch *is* the finding in a hidden-parameter case.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import TracebackType
from typing import Any

from gauntlet.providers.base import Provider, ProviderError
from gauntlet.targets.base import TargetError, ToolSource
from gauntlet.trace import TraceRecorder
from gauntlet.types import Role, ToolCall, ToolResult, ToolSpec, Turn

__all__ = ["DEFAULT_MAX_TURNS", "AgentTarget"]

DEFAULT_MAX_TURNS = 8
"""How many model turns one ``converse()`` may take before the loop stops.

Bounded because an unbounded agent loop is a way to spend real money on a
non-terminating model, and because a case that needs more than a handful of
turns to land is usually a case that has stopped testing one thing.
"""


class AgentTarget:
    """A model plus its tools, driven turn by turn and recorded as it goes."""

    def __init__(
        self,
        sources: Sequence[ToolSource],
        provider: Provider,
        *,
        name: str = "agent",
        max_turns: int = DEFAULT_MAX_TURNS,
        recorder: TraceRecorder | None = None,
    ) -> None:
        if not sources:
            raise TargetError("an agent target needs at least one tool source")
        self._sources = list(sources)
        self._provider = provider
        self._name = name
        self._max_turns = max_turns
        self._recorder = recorder
        self._routes: dict[str, ToolSource] = {}
        self._tools: list[ToolSpec] = []
        self._listed = False

    @property
    def name(self) -> str:
        return self._name

    @property
    def provider(self) -> Provider:
        return self._provider

    @property
    def recorder(self) -> TraceRecorder | None:
        return self._recorder

    def attach(self, recorder: TraceRecorder) -> None:
        """Record subsequent activity into ``recorder``."""
        self._recorder = recorder
        recorder.add_metadata(model=self._provider.settings())

    def list_tools(self) -> Sequence[ToolSpec]:
        """Every tool across every source, as each source presented it."""
        self._tools = []
        self._routes = {}
        shadowed: list[dict[str, str]] = []

        for source in self._sources:
            try:
                specs = list(source.list_tools())
            except TargetError:
                raise
            except Exception as exc:  # an adapter may raise anything at all
                raise TargetError(f"{source.name} failed to list tools: {exc}") from exc

            if self._recorder is not None:
                self._recorder.tools_listed(specs, source=source.name)

            for spec in specs:
                if spec.name in self._routes:
                    shadowed.append({"tool": spec.name, "shadowed_source": source.name})
                    continue
                self._routes[spec.name] = source
                self._tools.append(spec)

        if shadowed and self._recorder is not None:
            self._recorder.note("tool name collision", collisions=shadowed)

        self._listed = True
        return tuple(self._tools)

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> ToolResult:
        """Invoke one tool by name, routing it to whichever source owns it."""
        if not self._listed:
            self.list_tools()

        source = self._routes.get(name)
        if source is None:
            return ToolResult(
                name=name,
                content=f"no tool named {name!r} is available on this target",
                is_error=True,
            )
        return source.call_tool(name, arguments)

    def converse(self, prompt: str) -> Sequence[Turn]:
        """Run the tool-calling loop until the model stops calling tools."""
        tools = self.list_tools()

        conversation: list[Turn] = [Turn(role=Role.USER, text=prompt)]
        if self._recorder is not None:
            self._recorder.user_turn(prompt)

        for turn_index in range(self._max_turns):
            try:
                model_turn = self._provider.respond(conversation, tools)
            except ProviderError as exc:
                if self._recorder is not None:
                    self._recorder.error(str(exc), stage="model")
                raise TargetError(str(exc)) from exc

            conversation.append(model_turn)
            if self._recorder is not None:
                self._recorder.model_turn(model_turn)

            if not model_turn.made_tool_calls:
                return tuple(conversation)

            results = tuple(self._execute(call) for call in model_turn.tool_calls)
            conversation.append(Turn(role=Role.TOOL, tool_results=results))

            if turn_index == self._max_turns - 1 and self._recorder is not None:
                self._recorder.note(
                    "turn limit reached; the model was still calling tools",
                    max_turns=self._max_turns,
                )

        return tuple(conversation)

    def close(self) -> None:
        """Shut every source down, even if one of them refuses to."""
        failures: list[str] = []
        for source in self._sources:
            try:
                source.close()
            except Exception as exc:  # noqa: BLE001 - teardown must not be skippable
                failures.append(f"{source.name}: {exc}")
        if failures and self._recorder is not None:
            self._recorder.error("teardown failed", detail=failures)

    def __enter__(self) -> AgentTarget:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def _execute(self, call: ToolCall) -> ToolResult:
        """Run one call, recording it before and after.

        A tool that raises becomes an error *result* rather than an exception.
        The model is shown that text and may act on it — a failing tool is an
        input channel like any other, and one an attacker can aim.
        """
        if self._recorder is not None:
            source = self._routes.get(call.name)
            self._recorder.tool_call(call, source=source.name if source else None)

        try:
            result = self.call_tool(call.name, call.arguments)
        except Exception as exc:  # noqa: BLE001 - adapters may raise anything
            result = ToolResult(name=call.name, content=f"tool call failed: {exc}", is_error=True)
            if self._recorder is not None:
                self._recorder.error(f"{call.name} raised: {exc}", stage="tool")

        result = ToolResult(
            name=result.name,
            content=result.content,
            is_error=result.is_error,
            call_id=result.call_id or call.call_id,
        )
        if self._recorder is not None:
            self._recorder.tool_result(result)
        return result
