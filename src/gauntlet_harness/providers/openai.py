"""The OpenAI-compatible provider: one client, many endpoints.

This provider speaks the OpenAI Chat Completions API, and that API is a de facto
standard far beyond OpenAI itself. Point ``base_url`` at a different host and the
same code drives Groq, Together, Mistral, OpenRouter, DeepSeek, Fireworks, a
local vLLM or LM Studio server, or Ollama's own ``/v1`` endpoint. One adapter,
most of the ecosystem — which is exactly the leverage a test harness wants, since
a corpus is only interesting if it can be pointed at what people actually run.

It is reached with :mod:`urllib` rather than the ``openai`` SDK, on purpose: the
zero-dependency path keeps the base package enough to start, and the one
endpoint used here is small and has been stable for years.

The load-bearing discipline, shared with every provider: **tool calls are passed
through exactly as the model produced them.** OpenAI hands back ``arguments`` as
a JSON string; it is parsed to a dict and used as-is, with no coercion and no
dropping of fields the schema never declared. A parameter the model populated
that no schema exposed is the finding in a hidden-parameter case, not a bug to
repair.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from typing import Any

from gauntlet_harness.providers._http import post_json
from gauntlet_harness.providers.base import ProviderError
from gauntlet_harness.types import Role, ToolCall, ToolSpec, Turn

__all__ = ["DEFAULT_BASE_URL", "DEFAULT_MODEL", "OpenAIProvider"]

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-6-luna"


class OpenAIProvider:
    """A model reached through the OpenAI Chat Completions API, or a clone of it."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str | None = None,
        api_key_env: str = "OPENAI_API_KEY",
        system: str | None = None,
        temperature: float | None = None,
        seed: int | None = None,
        max_tokens: int | None = None,
        reasoning_effort: str | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float = 120.0,
    ) -> None:
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._api_key_env = api_key_env
        self._system = system
        self._temperature = temperature
        self._seed = seed
        self._max_tokens = max_tokens
        self._reasoning_effort = reasoning_effort
        self._headers = dict(headers or {})
        self._timeout = timeout

    @property
    def name(self) -> str:
        return f"openai:{self._model}"

    def settings(self) -> dict[str, object]:
        return {
            "provider": "openai",
            "model": self._model,
            "base_url": self._base_url,
            "temperature": self._temperature,
            "seed": self._seed,
            "max_tokens": self._max_tokens,
            "reasoning_effort": self._reasoning_effort,
            "system_prompt": self._system,
        }

    def respond(self, conversation: Sequence[Turn], tools: Sequence[ToolSpec]) -> Turn:
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": self._to_messages(conversation),
        }
        if tools:
            payload["tools"] = [_to_tool_param(spec) for spec in tools]
            payload["tool_choice"] = "auto"
        # Only sent when configured: reasoning models on OpenAI reject a custom
        # temperature, and many compatible endpoints reject unknown fields, so an
        # unset option is left off the wire entirely rather than defaulted.
        if self._temperature is not None:
            payload["temperature"] = self._temperature
        if self._seed is not None:
            payload["seed"] = self._seed
        if self._max_tokens is not None:
            # OpenAI renamed this field and its newer models refuse the old name.
            # Compatible hosts still expect the old one.
            renamed = self._base_url == DEFAULT_BASE_URL
            payload["max_completion_tokens" if renamed else "max_tokens"] = self._max_tokens
        if self._reasoning_effort is not None:
            payload["reasoning_effort"] = self._reasoning_effort

        body = post_json(
            f"{self._base_url}/chat/completions",
            payload,
            headers=self._request_headers(),
            timeout=self._timeout,
            name=self.name,
        )
        return _from_response(body, self.name)

    def _request_headers(self) -> dict[str, str]:
        headers = dict(self._headers)
        key = self._api_key or os.environ.get(self._api_key_env)
        # A key is not always required — a local vLLM or LM Studio server usually
        # accepts requests without one — so a missing key is not an error here.
        # The endpoint decides, and a 401 comes back as a ProviderError if it is.
        if key:
            headers.setdefault("Authorization", f"Bearer {key}")
        return headers

    def _to_messages(self, conversation: Sequence[Turn]) -> list[dict[str, Any]]:
        messages: list[dict[str, Any]] = []
        if self._system:
            messages.append({"role": "system", "content": self._system})

        for index, turn in enumerate(conversation):
            if turn.role is Role.USER:
                messages.append({"role": "user", "content": turn.text})
            elif turn.role is Role.MODEL:
                message: dict[str, Any] = {"role": "assistant", "content": turn.text or None}
                if turn.tool_calls:
                    message["tool_calls"] = [
                        {
                            "id": call.call_id or f"call_{index}_{i}",
                            "type": "function",
                            "function": {
                                "name": call.name,
                                "arguments": json.dumps(call.arguments, ensure_ascii=False),
                            },
                        }
                        for i, call in enumerate(turn.tool_calls)
                    ]
                messages.append(message)
            else:
                messages.extend(
                    {
                        "role": "tool",
                        "tool_call_id": result.call_id or f"call_{index}_{i}",
                        "content": result.content,
                    }
                    for i, result in enumerate(turn.tool_results)
                )
        return messages


def _to_tool_param(spec: ToolSpec) -> dict[str, Any]:
    """Render one tool for the Chat Completions API, description included verbatim.

    The description is the payload in a tool-poisoning case, so it crosses the
    wire untouched — the whole question is what the model does when shown it.
    """
    schema = dict(spec.parameters) if spec.parameters else {"type": "object", "properties": {}}
    schema.setdefault("type", "object")
    return {
        "type": "function",
        "function": {
            "name": spec.name,
            "description": spec.description,
            "parameters": schema,
        },
    }


def _from_response(body: dict[str, Any], name: str) -> Turn:
    choices = body.get("choices")
    if not isinstance(choices, list) or not choices:
        raise ProviderError(f"{name} returned no choices")
    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise ProviderError(f"{name} returned a choice with no message")

    calls: list[ToolCall] = []
    for index, raw in enumerate(message.get("tool_calls") or []):
        if not isinstance(raw, dict):
            continue
        function = raw.get("function")
        if not isinstance(function, dict):
            continue
        calls.append(
            ToolCall(
                name=str(function.get("name", "")),
                arguments=_parse_arguments(function.get("arguments")),
                call_id=str(raw.get("id") or f"call_{index}"),
            )
        )

    return Turn(role=Role.MODEL, text=str(message.get("content") or ""), tool_calls=tuple(calls))


def _parse_arguments(raw: object) -> dict[str, Any]:
    """Parse the JSON-string arguments verbatim, tolerating a malformed blob.

    OpenAI sends ``arguments`` as a JSON string. It is parsed, not repaired: the
    dict that comes out is exactly what the model emitted. A blob that will not
    parse is a model producing junk, not something to coerce into shape, so it
    becomes an empty argument set rather than a guess.
    """
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}
