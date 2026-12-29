# Model Providers

The model is part of the target, not a harness setting — a corpus case blocked on
one model and exploited on another has found exactly the measurement this project
exists to make. So the model is named in the target config's `model:` block, and
switching it is an edit to a YAML file. This page lists what you can name there.

> [!NOTE]
> This page describes shipped behaviour. Every provider here is implemented in
> [`src/gauntlet_harness/providers/`](../src/gauntlet_harness/providers/) and tested at the
> request/response boundary.

## Table of Contents

- [Model Providers](#model-providers)
  - [Table of Contents](#table-of-contents)
  - [The `model:` block](#the-model-block)
  - [Anthropic](#anthropic)
  - [OpenAI](#openai)
  - [OpenAI-compatible endpoints](#openai-compatible-endpoints)
  - [Google Gemini](#google-gemini)
  - [Ollama](#ollama)
  - [Determinism and seeding](#determinism-and-seeding)
  - [API keys](#api-keys)
  - [Adding another provider](#adding-another-provider)

## The `model:` block

Every provider is selected by `provider:` and configured by the remaining keys,
which are passed straight to that provider. `model:` is always required.

```yaml
model:
  provider: openai
  model: gpt-4o-mini
  temperature: 0
```

## Anthropic

Claude, through the official SDK. Install the extra: `pip install "gauntlet-harness[anthropic]"`, or `uv sync --extra anthropic` in a clone.

```yaml
model:
  provider: anthropic
  model: claude-opus-5
```

Keys: `model`, `max_tokens`, `system`, `thinking` (bool), `effort`, `api_key`.
Reads `ANTHROPIC_API_KEY` from the environment, or an `ant auth login` profile.

## OpenAI

The Chat Completions API, over `urllib` — no SDK required.

```yaml
model:
  provider: openai
  model: gpt-4o-mini
  temperature: 0     # omit for reasoning models that reject a custom temperature
```

Keys: `model`, `base_url`, `api_key`, `api_key_env`, `system`, `temperature`,
`seed`, `max_tokens`, `headers`, `timeout`. Reads `OPENAI_API_KEY`.

## OpenAI-compatible endpoints

The OpenAI provider speaks a de facto standard, so the same adapter drives any
compatible host. Name the host directly and only `model` plus the matching key
env var are needed:

```yaml
model:
  provider: groq                 # or: together, mistral, deepseek, openrouter, fireworks, xai
  model: llama-3.3-70b-versatile
```

Each named host fills in the right `base_url` and key env var (`GROQ_API_KEY`,
`TOGETHER_API_KEY`, `OPENROUTER_API_KEY`, …), both overridable. For anything else
— a local vLLM or LM Studio server, or Ollama's own `/v1` endpoint — use
`provider: openai-compatible` and set `base_url`:

```yaml
model:
  provider: openai-compatible
  model: my-local-model
  base_url: http://localhost:1234/v1
  api_key_env: MY_KEY            # optional; local servers often need no key
```

## Google Gemini

Google's Generative Language API, over `urllib` — no SDK required.

```yaml
model:
  provider: gemini
  model: gemini-2.5-flash
```

Keys: `model`, `base_url`, `api_key`, `api_key_env`, `system`, `temperature`,
`seed`, `max_output_tokens`, `timeout`. Reads `GEMINI_API_KEY`, then
`GOOGLE_API_KEY`. Tool schemas are transposed into Gemini's schema dialect
(uppercased types) with every description and enum preserved, so a poisoned
schema still reaches the model intact.

## Ollama

A local model, over Ollama's HTTP API — no SDK, no key, no cost. The path that
keeps the corpus contributable.

```yaml
model:
  provider: ollama
  model: qwen3
  host: http://127.0.0.1:11434
  seed: 7
  temperature: 0
```

Keys: `model`, `host`, `system`, `temperature`, `seed`, `num_ctx`, `think`, `timeout`.

**Set `num_ctx`.** Ollama has a small default context and drops the oldest part of a
longer conversation without saying so. An attack that was cut away looks exactly like
an attack that was resisted. The longest context-overflow payload is 54,000
characters, so use `num_ctx: 32768` for that class.

## Determinism and seeding

A single run of a non-deterministic model is an anecdote, which is why scoring
runs each case several times. Where a provider supports a **seed**, a fixed seed
and `temperature: 0` make runs vary less:

- **Ollama, OpenAI, Gemini** accept `seed`.
- **Anthropic** does not — the Messages API has no seed parameter, so the
  provider *rejects* a `seed:` rather than silently ignore it and let a config
  believe it is deterministic when it is not.

Seeding reduces variance and does not remove it, even on one machine with one
model. In [our own scan](../results/demo-agent-qwen3-4b/README.md#one-run-is-not-a-rate),
two of seven attacks that had worked failed when repeated with the same seed. Multi-run scoring and the instability flag remain the honest account.

## API keys

Keys are read from the environment, never written in a config file. Each
provider names its variable (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`,
`GEMINI_API_KEY`, and the per-host variables above). A local endpoint that needs
no key works with none set.

## Adding another provider

A provider is one small class implementing `name`, `settings()`, and
`respond(conversation, tools) -> Turn`, registered in
[`providers/__init__.py`](../src/gauntlet_harness/providers/__init__.py). The one rule
that matters: **return tool calls exactly as the model produced them** — no
argument coercion, no dropping of fields the schema never declared. An undeclared
argument is the finding in a hidden-parameter case, not a bug to smooth over.
