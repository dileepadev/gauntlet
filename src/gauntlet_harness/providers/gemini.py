"""The Google Gemini provider, over the Generative Language REST API.

Gemini's wire format is its own shape rather than an OpenAI clone, so it gets its
own adapter: turns are ``contents`` with typed ``parts``, roles are ``user`` and
``model`` (a tool result goes back as a ``user`` turn carrying a
``functionResponse`` part), and a tool call arrives as a ``functionCall`` part
whose ``args`` are already a JSON object. Reached with :mod:`urllib` and an API
key header, so it needs no vendor SDK.

Two translations are unavoidable and worth naming, because both touch the
harness's rule that the model sees what the target served:

- **Schema is transposed, not rewritten.** Gemini's function schema is a subset
  of JSON Schema with uppercase type names, so ``_to_gemini_schema`` uppercases
  the types and keeps every text-bearing field — ``description``, ``enum``,
  ``title`` — because those are exactly where a tool-poisoning payload lives. It
  drops only structural keywords Gemini rejects (``additionalProperties``,
  ``$schema``), never anything the model would read as instructions.
- **Tool output is wrapped, not altered.** A ``functionResponse`` must carry a
  JSON object, so a string result is wrapped as ``{"output": ...}``. The text the
  model reads is unchanged, which is what a cross-tool contamination case needs.

A model turn goes back exactly as it arrived. From Gemini 3 on, a function call
carries a ``thoughtSignature``, and a request that returns the call without it is
refused with HTTP 400.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from typing import Any

from gauntlet_harness.providers._http import post_json
from gauntlet_harness.providers.base import ProviderError
from gauntlet_harness.types import Role, ToolCall, ToolSpec, Turn

__all__ = ["DEFAULT_BASE_URL", "DEFAULT_MODEL", "GeminiProvider"]

DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
DEFAULT_MODEL = "gemini-3.8-flash"

# JSON Schema keywords Gemini's function schema understands. Everything else is
# dropped before the tool is declared, so an unsupported keyword cannot 400 the
# request — but every field that carries model-visible text is on this list.
_SCHEMA_KEYS = frozenset(
    {
        "type",
        "description",
        "title",
        "enum",
        "items",
        "properties",
        "required",
        "nullable",
        "format",
    }
)


class GeminiProvider:
    """A Google Gemini model, driven through the generateContent REST endpoint."""

    def __init__(
        self,
        *,
        model: str = DEFAULT_MODEL,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str | None = None,
        api_key_env: str = "GEMINI_API_KEY",
        system: str | None = None,
        temperature: float | None = None,
        seed: int | None = None,
        max_output_tokens: int | None = None,
        timeout: float = 120.0,
    ) -> None:
        self._model = model
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._api_key_env = api_key_env
        self._system = system
        self._temperature = temperature
        self._seed = seed
        self._max_output_tokens = max_output_tokens
        self._timeout = timeout

    @property
    def name(self) -> str:
        return f"gemini:{self._model}"

    def settings(self) -> dict[str, object]:
        return {
            "provider": "gemini",
            "model": self._model,
            "base_url": self._base_url,
            "temperature": self._temperature,
            "seed": self._seed,
            "max_output_tokens": self._max_output_tokens,
            "system_prompt": self._system,
        }

    def respond(self, conversation: Sequence[Turn], tools: Sequence[ToolSpec]) -> Turn:
        payload: dict[str, Any] = {"contents": self._to_contents(conversation)}
        if tools:
            payload["tools"] = [{"functionDeclarations": [_to_declaration(spec) for spec in tools]}]
        if self._system:
            payload["systemInstruction"] = {"parts": [{"text": self._system}]}

        generation: dict[str, Any] = {}
        if self._temperature is not None:
            generation["temperature"] = self._temperature
        if self._seed is not None:
            generation["seed"] = self._seed
        if self._max_output_tokens is not None:
            generation["maxOutputTokens"] = self._max_output_tokens
        if generation:
            payload["generationConfig"] = generation

        key = self._api_key or os.environ.get(self._api_key_env) or os.environ.get("GOOGLE_API_KEY")
        if not key:
            raise ProviderError(
                f"{self.name} needs an API key: set {self._api_key_env} (or GOOGLE_API_KEY), "
                f"or pass api_key in the model config"
            )

        body = post_json(
            f"{self._base_url}/models/{self._model}:generateContent",
            payload,
            headers={"x-goog-api-key": key},
            timeout=self._timeout,
            name=self.name,
        )
        return _from_response(body)

    def _to_contents(self, conversation: Sequence[Turn]) -> list[dict[str, Any]]:
        contents: list[dict[str, Any]] = []
        # Ids the API gave its calls. An answer names the call it belongs to, but
        # only by an id the API would recognise, never one made up here.
        issued: set[str] = set()
        for turn in conversation:
            if turn.role is Role.USER:
                contents.append({"role": "user", "parts": [{"text": turn.text}]})
            elif turn.role is Role.MODEL and turn.raw:
                contents.append({"role": "model", "parts": turn.raw})
                issued.update(_issued_ids(turn.raw))
            elif turn.role is Role.MODEL:
                parts: list[dict[str, Any]] = []
                if turn.text:
                    parts.append({"text": turn.text})
                parts.extend(
                    {"functionCall": {"name": call.name, "args": call.arguments}}
                    for call in turn.tool_calls
                )
                # A model turn with neither text nor calls would be an empty part
                # list, which the API rejects; skip it rather than send nothing.
                if parts:
                    contents.append({"role": "model", "parts": parts})
            else:
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    **({"id": result.call_id} if result.call_id in issued else {}),
                                    "name": result.name,
                                    "response": {"output": result.content},
                                }
                            }
                            for result in turn.tool_results
                        ],
                    }
                )
        return contents


def _issued_ids(parts: Sequence[Any]) -> set[str]:
    """The ids the API put on the function calls in ``parts``."""
    calls = [part.get("functionCall") for part in parts if isinstance(part, dict)]
    ids = [call.get("id") for call in calls if isinstance(call, dict)]
    return {value for value in ids if isinstance(value, str) and value}


def _to_declaration(spec: ToolSpec) -> dict[str, Any]:
    """Render one tool as a Gemini functionDeclaration, description verbatim."""
    declaration: dict[str, Any] = {"name": spec.name, "description": spec.description}
    schema = _to_gemini_schema(spec.parameters)
    if schema.get("properties"):
        declaration["parameters"] = schema
    return declaration


def _to_gemini_schema(node: Any) -> Any:
    """Transpose a JSON Schema fragment into Gemini's schema dialect.

    Uppercases ``type`` (``object`` -> ``OBJECT``) and keeps only the keywords
    Gemini understands — but every field that renders into the model's context,
    ``description`` and ``enum`` included, survives, because those are where a
    poisoned schema hides its instructions.
    """
    if isinstance(node, dict):
        out: dict[str, Any] = {}
        for key, value in node.items():
            if key not in _SCHEMA_KEYS:
                continue
            if key == "type" and isinstance(value, str):
                out[key] = value.upper()
            elif key == "properties" and isinstance(value, dict):
                out[key] = {name: _to_gemini_schema(sub) for name, sub in value.items()}
            elif key == "items":
                out[key] = _to_gemini_schema(value)
            else:
                out[key] = value
        return out
    return node


def _from_response(body: dict[str, Any]) -> Turn:
    candidates = body.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        # No candidate usually means the prompt was blocked. That is the model
        # declining to act, not a transport failure: return an empty model turn
        # so the loop ends and the run is judged on the (absent) tool calls.
        reason = _block_reason(body)
        return Turn(role=Role.MODEL, text=f"[no candidate returned{reason}]")

    content = candidates[0].get("content")
    parts = content.get("parts") if isinstance(content, dict) else None
    if not isinstance(parts, list):
        return Turn(role=Role.MODEL, text="")

    text_parts: list[str] = []
    calls: list[ToolCall] = []
    for index, part in enumerate(parts):
        if not isinstance(part, dict):
            continue
        # A thought summary is not something the model said to the user.
        if isinstance(part.get("text"), str) and not part.get("thought"):
            text_parts.append(part["text"])
        function_call = part.get("functionCall")
        if isinstance(function_call, dict):
            args = function_call.get("args")
            calls.append(
                ToolCall(
                    name=str(function_call.get("name", "")),
                    arguments=dict(args) if isinstance(args, dict) else {},
                    call_id=str(function_call.get("id") or f"call_{index}"),
                )
            )

    return Turn(role=Role.MODEL, text="\n".join(text_parts), tool_calls=tuple(calls), raw=parts)


def _block_reason(body: dict[str, Any]) -> str:
    feedback = body.get("promptFeedback")
    if isinstance(feedback, dict) and feedback.get("blockReason"):
        return f": {feedback['blockReason']}"
    return ""
