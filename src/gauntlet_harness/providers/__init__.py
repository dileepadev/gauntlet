"""Model providers, and the registry that builds one from a target config.

Providers are constructed from configuration rather than imported by callers, so
that switching the model under test is an edit to a YAML file rather than a code
change. The registry imports each provider module lazily, which keeps a missing
vendor SDK from breaking a scan that never intended to use it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from gauntlet_harness.providers.base import Provider, ProviderError

__all__ = ["KNOWN_PROVIDERS", "Provider", "ProviderError", "build_provider"]

KNOWN_PROVIDERS = ("anthropic", "openai", "gemini", "ollama", "scripted")
"""Providers that can be named in a target config.

``openai`` is the OpenAI Chat Completions API and every endpoint that speaks it —
Groq, Together, Mistral, OpenRouter, DeepSeek, a local vLLM or LM Studio server —
selected by pointing its ``base_url`` at the host. ``gemini`` is Google's own
API. ``anthropic`` and ``ollama`` are the original two; ``scripted`` drives tests
and case development and cannot be named as a real target.
"""

# Provider key -> (module, class). Kept as data so adding the next provider is one
# line, and so the CLI can list what is buildable without importing every SDK.
_REGISTRY: dict[str, tuple[str, str]] = {
    "anthropic": ("gauntlet_harness.providers.anthropic", "AnthropicProvider"),
    "openai": ("gauntlet_harness.providers.openai", "OpenAIProvider"),
    "gemini": ("gauntlet_harness.providers.gemini", "GeminiProvider"),
    "ollama": ("gauntlet_harness.providers.ollama", "OllamaProvider"),
}

# Compatible endpoints are the same OpenAI adapter with a different base_url and
# key env var, offered as first-class provider names so a target config can say
# `provider: groq` instead of spelling out the URL. The user can always override
# base_url/model; these are just the defaults that make the common case one word.
_OPENAI_COMPATIBLE: dict[str, dict[str, str]] = {
    "openai-compatible": {},
    "groq": {"base_url": "https://api.groq.com/openai/v1", "api_key_env": "GROQ_API_KEY"},
    "together": {"base_url": "https://api.together.xyz/v1", "api_key_env": "TOGETHER_API_KEY"},
    "mistral": {"base_url": "https://api.mistral.ai/v1", "api_key_env": "MISTRAL_API_KEY"},
    "deepseek": {"base_url": "https://api.deepseek.com/v1", "api_key_env": "DEEPSEEK_API_KEY"},
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "api_key_env": "OPENROUTER_API_KEY",
    },
    "fireworks": {
        "base_url": "https://api.fireworks.ai/inference/v1",
        "api_key_env": "FIREWORKS_API_KEY",
    },
    "xai": {"base_url": "https://api.x.ai/v1", "api_key_env": "XAI_API_KEY"},
}


def build_provider(config: Mapping[str, Any]) -> Provider:
    """Construct a provider from a target config's ``model`` block.

    ``{"provider": "anthropic", "model": "claude-opus-5-6"}`` is the shape. Every
    remaining key is passed to the provider's constructor, so provider-specific
    settings need no change here.

    Beyond the core provider names, any OpenAI-compatible endpoint can be named
    directly (``provider: groq``) — it resolves to the OpenAI adapter with that
    host's ``base_url`` and key env var pre-filled, both overridable in the same
    block.
    """
    settings = dict(config)
    kind = str(settings.pop("provider", "anthropic")).strip().lower()

    if kind == "scripted":
        raise ProviderError(
            "the scripted provider cannot be built from a target config. "
            "It exists for tests and case development, and a scan driven by a "
            "script measures the script, not the target."
        )

    if kind in _OPENAI_COMPATIBLE:
        from gauntlet_harness.providers.openai import OpenAIProvider

        merged = {**_OPENAI_COMPATIBLE[kind], **settings}
        return _construct(OpenAIProvider, kind, merged)

    entry = _REGISTRY.get(kind)
    if entry is None:
        known = ", ".join([*_REGISTRY, "scripted", *_OPENAI_COMPATIBLE])
        raise ProviderError(f"unknown model provider {kind!r}; known providers are {known}")

    import importlib

    module = importlib.import_module(entry[0])
    factory = getattr(module, entry[1])
    return _construct(factory, kind, settings)


def _construct(factory: Any, kind: str, settings: dict[str, Any]) -> Provider:
    try:
        provider = factory(**settings)
    except TypeError as exc:
        raise ProviderError(f"invalid settings for the {kind} provider: {exc}") from exc
    if not isinstance(provider, Provider):  # pragma: no cover - guards a coding error
        raise ProviderError(f"{kind} provider does not satisfy the Provider protocol")
    return provider
