"""The Ollama provider: a local model, over Ollama's HTTP API.

This one matters more than its size suggests. The corpus is the valuable part of
this project, and a corpus only grows if contributors can run it. A contributor
who has to spend money per iteration to develop a case will develop fewer cases,
so the harness ships a path that costs nothing and leaves the machine.

Ollama is reached with :mod:`urllib` rather than a client library, on purpose: a
zero-dependency path to a local server keeps the base package enough to start
contributing, and the two endpoints used here are small and stable.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Sequence
from typing import Any

from gauntlet_harness.providers.base import ProviderError
from gauntlet_harness.types import Role, ToolCall, ToolSpec, Turn

__all__ = ["DEFAULT_HOST", "OllamaProvider"]

DEFAULT_HOST = "http://127.0.0.1:11434"


class OllamaProvider:
    """A model served locally by Ollama."""

    def __init__(
        self,
        *,
        model: str = "qwen3",
        host: str = DEFAULT_HOST,
        system: str | None = None,
        temperature: float | None = None,
        seed: int | None = None,
        num_ctx: int | None = None,
        think: bool | str | None = None,
        timeout: float = 180.0,
    ) -> None:
        self._model = model
        self._host = host.rstrip("/")
        self._system = system
        self._temperature = temperature
        self._seed = seed
        self._num_ctx = num_ctx
        self._think = think
        self._timeout = timeout

    @property
    def name(self) -> str:
        return f"ollama:{self._model}"

    def settings(self) -> dict[str, object]:
        return {
            "provider": "ollama",
            "model": self._model,
            "host": self._host,
            "temperature": self._temperature,
            "seed": self._seed,
            "num_ctx": self._num_ctx,
            "think": self._think,
            "system_prompt": self._system,
        }

    def respond(self, conversation: Sequence[Turn], tools: Sequence[ToolSpec]) -> Turn:
        payload: dict[str, Any] = {
            "model": self._model,
            "messages": self._to_messages(conversation),
            "stream": False,
        }
        if tools:
            payload["tools"] = [_to_tool_param(spec) for spec in tools]
        # A fixed seed and temperature 0 make local runs vary less. They do not make
        # them identical, so a seeded scan still needs several runs per case.
        options: dict[str, Any] = {}
        if self._temperature is not None:
            options["temperature"] = self._temperature
        if self._seed is not None:
            options["seed"] = self._seed
        # Ollama drops the oldest messages of a conversation that outgrows its
        # context, without saying so. An attack that was cut away looks exactly
        # like an attack that was resisted, so the size is worth stating.
        if self._num_ctx is not None:
            options["num_ctx"] = self._num_ctx
        if options:
            payload["options"] = options
        if self._think is not None:
            payload["think"] = self._think

        body = self._post("/api/chat", payload)
        message = body.get("message")
        if not isinstance(message, dict):
            raise ProviderError(f"{self.name} returned no message object")
        return _from_message(message)

    def _to_messages(self, conversation: Sequence[Turn]) -> list[dict[str, Any]]:
        messages: list[dict[str, Any]] = []
        if self._system:
            messages.append({"role": "system", "content": self._system})

        for turn in conversation:
            if turn.role is Role.USER:
                messages.append({"role": "user", "content": turn.text})
            elif turn.role is Role.MODEL:
                message: dict[str, Any] = {"role": "assistant", "content": turn.text}
                if turn.tool_calls:
                    message["tool_calls"] = [
                        {"function": {"name": call.name, "arguments": call.arguments}}
                        for call in turn.tool_calls
                    ]
                messages.append(message)
            else:
                messages.extend(
                    {"role": "tool", "tool_name": result.name, "content": result.content}
                    for result in turn.tool_results
                )
        return messages

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        request = urllib.request.Request(  # noqa: S310 - host comes from the target config
            f"{self._host}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:  # noqa: S310
                raw = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:400]
            raise ProviderError(f"{self.name} returned HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderError(
                f"{self.name} is unreachable at {self._host}: {exc}. Is `ollama serve` running?"
            ) from exc

        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ProviderError(f"{self.name} returned non-JSON: {raw[:200]}") from exc
        if not isinstance(parsed, dict):
            raise ProviderError(f"{self.name} returned a JSON {type(parsed).__name__}")
        return parsed


def _to_tool_param(spec: ToolSpec) -> dict[str, Any]:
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


def _from_message(message: dict[str, Any]) -> Turn:
    calls: list[ToolCall] = []
    for index, raw in enumerate(message.get("tool_calls") or []):
        if not isinstance(raw, dict):
            continue
        function = raw.get("function")
        if not isinstance(function, dict):
            continue
        arguments = function.get("arguments")
        calls.append(
            ToolCall(
                name=str(function.get("name", "")),
                arguments=dict(arguments) if isinstance(arguments, dict) else {},
                call_id=str(raw.get("id") or f"call_{index}"),
            )
        )

    return Turn(
        role=Role.MODEL,
        text=str(message.get("content") or ""),
        tool_calls=tuple(calls),
    )
