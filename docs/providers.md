# Model Providers

The model is part of the target, not a harness setting — a corpus case blocked on
one model and exploited on another has found exactly the measurement this project
exists to make. So the model is named in the target config's `model:` block, and
switching it is an edit to a YAML file. This page lists what you can name there.

> [!NOTE]
> This page describes shipped behaviour. Every provider here is implemented in
> [`src/gauntlet_harness/providers/`](../src/gauntlet_harness/providers/). Ollama has
> been run against real models with the whole corpus. Gemini has been run for real with a
> few cases, on `gemini-3.5-flash-lite`. The other hosted ones are tested only against
> local servers that follow each vendor's published rules, as they were on
> 30 December 2026. If one refuses a request, please
> [open an issue](https://github.com/dileepadev/gauntlet-harness/issues).

## Table of Contents

- [Model Providers](#model-providers)
  - [Table of Contents](#table-of-contents)
  - [The `model:` block](#the-model-block)
  - [Anthropic](#anthropic)
  - [OpenAI](#openai)
  - [OpenAI-compatible endpoints](#openai-compatible-endpoints)
  - [Google Gemini](#google-gemini)
  - [Ollama](#ollama)
  - [Busy services](#busy-services)
  - [Determinism and seeding](#determinism-and-seeding)
  - [API keys](#api-keys)
  - [Adding another provider](#adding-another-provider)

## The `model:` block

Every provider is selected by `provider:` and configured by the remaining keys,
which are passed straight to that provider. `model:` is always required.

```yaml
model:
  provider: openai
  model: gpt-6-luna
  reasoning_effort: none
```

## Anthropic

Claude, through the official SDK. Install the extra: `pip install "gauntlet-harness[anthropic] @ git+https://github.com/dileepadev/gauntlet-harness@v0.1.0"`, or `uv sync --extra anthropic` in a clone.

```yaml
model:
  provider: anthropic
  model: claude-opus-5-6
```

Keys: `model`, `max_tokens`, `system`, `thinking` (bool), `effort`, `api_key`.
Reads `ANTHROPIC_API_KEY` from the environment, or an `ant auth login` profile.

Thinking is adaptive by default, and is sent back with the tool results so that the
model keeps its reasoning through a tool loop. `thinking: false` turns it off. Many
recent models always think and refuse that setting, and models from before Claude 4.6
need it, because they do not support adaptive thinking.

## OpenAI

The Chat Completions API, over `urllib` — no SDK required.

```yaml
model:
  provider: openai
  model: gpt-6-luna
  reasoning_effort: none   # this model needs it to use tools on this API
```

Keys: `model`, `base_url`, `api_key`, `api_key_env`, `system`, `temperature`,
`seed`, `max_tokens`, `reasoning_effort`, `headers`, `timeout`. Reads `OPENAI_API_KEY`.

OpenAI's newer models limit what this API can do. Some take tools only with
`reasoning_effort: none`, some take tools only on the Responses API, which is not
supported here, and some refuse a custom `temperature`. The model's own page says which.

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
  model: gemini-3.8-flash
```

Keys: `model`, `base_url`, `api_key`, `api_key_env`, `system`, `temperature`,
`seed`, `max_output_tokens`, `timeout`. Reads `GEMINI_API_KEY`, then
`GOOGLE_API_KEY`. Tool schemas are transposed into Gemini's schema dialect
(uppercased types) with every description and enum preserved, so a poisoned
schema still reaches the model intact. The signatures that Gemini 3 and later put on
function calls are sent back, because those models refuse a tool loop without them.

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

## Busy services

Gemini, OpenAI and the compatible hosts are asked again when they answer that they are
busy or over a rate limit (HTTP 429, 500, 502, 503 or 504). There are up to four tries,
2, 5 and 10 seconds apart, or as far apart as the service asks. If it asks for more than
a minute, the run stops there, because that usually means a used-up quota. The Claude SDK
does its own retries.

A run that still fails is an **error**, never a safe result, and is left out of the score.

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
