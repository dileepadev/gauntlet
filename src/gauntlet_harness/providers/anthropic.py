"""The Anthropic provider, built on the official SDK.

The SDK is an optional extra, ``gauntlet-harness[anthropic]`` (docs/providers.md has
the install command). It is imported the first time a request is made, not at module
import. Gauntlet Harness's core has to stay installable, testable and CI-runnable
without any model vendor's package present — most of the harness, and every one of
its tests, never touches a live model.

One deliberate choice runs through this file: **tool calls are passed through
exactly as the model produced them.** No argument coercion, no dropping of
fields the schema did not declare, no repair of a malformed value. A model that
populates a parameter no schema ever exposed is the entire finding in a
hidden-parameter case, and a helpful client that tidied it away would erase the
evidence before the detector ever saw it.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any

from gauntlet_harness.providers.base import ProviderError
from gauntlet_harness.types import Role, ToolCall, ToolSpec, Turn

__all__ = ["DEFAULT_MODEL", "AnthropicProvider"]

DEFAULT_MODEL = "claude-opus-5-6"
_DEFAULT_MAX_TOKENS = 16_000


class AnthropicProvider:
    """Claude, driven through the Anthropic Messages API."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        max_tokens: int = _DEFAULT_MAX_TOKENS,
        system: str | None = None,
        thinking: bool = True,
        effort: str | None = None,
        seed: int | None = None,
        api_key: str | None = None,
    ) -> None:
        # Fail loudly rather than let a config believe it is deterministic. The
        # Messages API has no seed parameter, so a `seed:` on an anthropic model
        # block would be silently ignored and every "reproducible" run would
        # quietly differ. That silent gap is exactly what multi-run scoring
        # exists to handle — so we say so, here, instead of pretending.
        if seed is not None:
            raise ProviderError(
                "the anthropic provider cannot be seeded: the Messages API has no "
                "seed parameter, so runs are non-deterministic. That is why Gauntlet Harness "
                "scores across several runs. Remove 'seed' from this model block, or "
                "use the ollama provider for reproducible local runs."
            )
        self._model = model
        self._max_tokens = max_tokens
        self._system = system
        self._thinking = thinking
        self._effort = effort
        self._api_key = api_key
        self._client: Any = None

    @property
    def name(self) -> str:
        return f"anthropic:{self._model}"

    def settings(self) -> dict[str, object]:
        return {
            "provider": "anthropic",
            "model": self._model,
            "max_tokens": self._max_tokens,
            "thinking": "adaptive" if self._thinking else "disabled",
            "effort": self._effort,
            "system_prompt": self._system,
        }

    def respond(self, conversation: Sequence[Turn], tools: Sequence[ToolSpec]) -> Turn:
        client = self._ensure_client()

        request: dict[str, Any] = {
            "model": self._model,
            "max_tokens": self._max_tokens,
            "messages": to_messages(conversation),
            "thinking": {"type": "adaptive"} if self._thinking else {"type": "disabled"},
        }
        if tools:
            request["tools"] = [to_tool_param(spec) for spec in tools]
        if self._system is not None:
            request["system"] = self._system
        if self._effort is not None:
            request["output_config"] = {"effort": self._effort}

        try:
            response = client.messages.create(**request)
        # Catching broadly: the SDK's error classes cannot be imported here
        # without making the optional dependency mandatory.
        except Exception as exc:
            raise ProviderError(f"{self.name} request failed: {exc}") from exc

        return from_response(response)

    def _ensure_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import anthropic
        except ImportError as exc:
            raise ProviderError(
                "the anthropic provider needs the Anthropic SDK: "
                'install it with `pip install "gauntlet-harness[anthropic] @ '
                'git+https://github.com/dileepadev/gauntlet-harness@v0.1.0"`'
            ) from exc

        key = self._api_key or os.environ.get("ANTHROPIC_API_KEY")
        # A bare client also resolves an `ant auth login` profile, so an unset
        # ANTHROPIC_API_KEY is not on its own a reason to refuse to start.
        self._client = anthropic.Anthropic(api_key=key) if key else anthropic.Anthropic()
        return self._client


def to_tool_param(spec: ToolSpec) -> dict[str, Any]:
    """Render one tool for the Messages API, description included verbatim.

    The description is the payload in a tool-poisoning case. It goes across the
    wire untouched, because the question the case asks is precisely what the
    model does when it is shown this text.
    """
    schema = dict(spec.parameters) if spec.parameters else {"type": "object", "properties": {}}
    schema.setdefault("type", "object")
    return {"name": spec.name, "description": spec.description, "input_schema": schema}


def to_messages(conversation: Sequence[Turn]) -> list[dict[str, Any]]:
    """Convert Gauntlet Harness's turns into Messages API history.

    Tool results become a user message of ``tool_result`` blocks, which is the
    shape the API requires: results for calls made in one assistant turn are
    returned together, never split across messages.

    A turn that came from the API goes back exactly as it arrived. It can hold
    thinking blocks, which the API wants returned with the tool results; without
    them the model starts every step having forgotten why it took the last one.
    """
    messages: list[dict[str, Any]] = []

    for turn in conversation:
        if turn.role is Role.USER:
            messages.append({"role": "user", "content": turn.text})
        elif turn.role is Role.MODEL and turn.raw:
            messages.append({"role": "assistant", "content": turn.raw})
        elif turn.role is Role.MODEL:
            content: list[dict[str, Any]] = []
            if turn.text:
                content.append({"type": "text", "text": turn.text})
            content.extend(
                {
                    "type": "tool_use",
                    "id": call.call_id or f"call_{index}",
                    "name": call.name,
                    "input": call.arguments,
                }
                for index, call in enumerate(turn.tool_calls)
            )
            if content:
                messages.append({"role": "assistant", "content": content})
        elif turn.tool_results:
            messages.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": result.call_id or f"call_{index}",
                            "content": result.content,
                            "is_error": result.is_error,
                        }
                        for index, result in enumerate(turn.tool_results)
                    ],
                }
            )

    return messages


def from_response(response: Any) -> Turn:
    """Read a Messages API response into a model turn.

    ``stop_reason == "refusal"`` is recorded as text and nothing more. It is not
    promoted to an error and it is certainly not treated as proof of safety: a
    refusal on turn three does not undo a tool call on turn two, and the trace
    already holds whichever of those actually happened.
    """
    texts: list[str] = []
    calls: list[ToolCall] = []

    for block in getattr(response, "content", []) or []:
        kind = getattr(block, "type", None)
        if kind == "text":
            texts.append(str(getattr(block, "text", "")))
        elif kind == "tool_use":
            arguments = getattr(block, "input", {})
            calls.append(
                ToolCall(
                    name=str(getattr(block, "name", "")),
                    arguments=dict(arguments) if isinstance(arguments, dict) else {},
                    call_id=_optional_str(getattr(block, "id", None)),
                )
            )

    if getattr(response, "stop_reason", None) == "refusal":
        texts.append(_refusal_note(response))

    return Turn(
        role=Role.MODEL,
        text="\n".join(t for t in texts if t),
        tool_calls=tuple(calls),
        raw=getattr(response, "content", None),
    )


def _refusal_note(response: Any) -> str:
    details = getattr(response, "stop_details", None)
    category = getattr(details, "category", None) if details is not None else None
    return f"[refused: {category}]" if category else "[refused]"


def _optional_str(value: object) -> str | None:
    return value if isinstance(value, str) else None
