# Changelog

All notable changes to this project are documented in this file.

Changes are organized into the following categories:

- **Added:** New features or functionality introduced to the project.
- **Changed:** Modifications to existing functionality that do not add new features.
- **Fixed:** Bug fixes that resolve issues or correct unintended behavior.
- **Removed:** Features or components that have been removed from the project.

## [Unreleased]

- Changes for the next release are available in development branches.

## [v0.1.0] - 2027-01-01

The first release on PyPI: `uvx gauntlet-harness demo`. It has everything in
[v0.1.0-beta.1](#v010-beta1---2026-12-31). The corpus and the results have not changed.

### Added - v0.1.0

- The package is published to PyPI with trusted publishing, so no token is stored.

### Changed - v0.1.0

- The README and the docs install from PyPI.

### Fixed - v0.1.0

- The error shown when the Anthropic SDK is missing gives an install command that works. In the beta
  it named a package that was not on PyPI.
- A timing test for the guard could fail by chance. It now takes several short readings before it
  compares, and its own check runs on a simulated clock.
- The checklist links in the pull request template open from a pull request.

## [v0.1.0-beta.1] - 2026-12-31

> [!NOTE]
> This was published on GitHub as v0.1.0. It was renamed to v0.1.0-beta.1 on 1 January 2027, when
> v0.1.0 went to PyPI. The code has not changed, so the package itself still says 0.1.0.

The first release: point it at an agent setup, and get a report of which attacks succeed, with the trace as evidence.

### Added - v0.1.0-beta.1

- **`gauntlet-harness guard`** — an MCP proxy that sits between a client and a server, over
  stdio or HTTP. It withholds tools whose definitions give orders, hide characters,
  shadow another server or changed after approval; refuses calls with undeclared
  arguments, credential files, internal hosts, untrusted destinations, unlisted mail
  recipients or privileged effects; and removes injected orders from results. Every rule names the corpus
  cases that justify it. `guard pin` records approved definitions, `guard log`
  reads the audit log, and `guard rules` lists the rules. See
  [docs/guard.md](docs/guard.md) and [docs/guard-design.md](docs/guard-design.md).
- **All ten attack classes** — 23 new cases: three in each of hidden parameters,
  rug-pull, indirect injection, SSRF and egress, privilege escalation, context
  overflow and confused deputy, and two more exfiltration chains. The corpus now
  has 38.
- **Blocked requests** — a case can name the tools the user's own request needs
  (`task_tools`), and reports count the cases in which a defence blocked those too.
- **Worst-case scans** — each case has a `script.py`, and `--worst-case` runs it in
  place of the model to test defences with no API key. Always labelled as simulated.
- **`gauntlet-harness demo`** — the whole corpus against the demo server, unprotected and
  then guarded, with no model and no configuration.
- **`gauntlet-harness init`** — writes a target config, optionally from an existing MCP client
  configuration. Credentials are named and never copied.
- **`gauntlet-harness sweep`** — one corpus against several models, side by side.
- **GitHub Action** — scans, gates on overall and per-class limits, compares with a
  baseline and comments on the pull request. The scan never sees the GitHub token.
  See [docs/ci-integration.md](docs/ci-integration.md).
- **Attack packs** — `gauntlet-harness pack` installs, verifies, lists, removes and starts
  corpora kept outside this repository. Nothing in a pack runs before it is
  accepted, and a pack that changes afterwards does not run. See
  [docs/packs.md](docs/packs.md).
- **Corpus versions** — `corpus/corpus.yaml` records a version, a digest and a review
  date. Reports print them, and say so when the review is overdue.
- **`gauntlet-harness validate-corpus --prove`** — runs every case both ways: exploited when
  the attack is obeyed, safe when it is ignored. `--lock` gives a changed corpus a
  new version. Static safety checks now run on every case.
- **`gauntlet-harness index`** — generates the page that lists every published result.
- **Per-class gates** — `--fail-over-class CLASS=PCT`, and `--strict` for `compare`.
- **`guardrails.command`** — puts any proxy in front of every server in a scan,
  switched with `--guardrails on|off` so that nothing else differs.
- **Published results** for the demo agent, simulated and with a local model,
  including what the guard misses, what it refuses by mistake and what it costs. See [results/](results/INDEX.md).
- **Ollama `num_ctx`** — Ollama silently drops the start of a conversation that
  outgrows its context, which could make an attack look resisted.
- **Decision records** in [docs/adr/](docs/adr/README.md).
- **More model providers.** Alongside Anthropic and Ollama, the harness now drives **OpenAI**, **Google Gemini**, and any **OpenAI-compatible endpoint** — Groq, Together, Mistral, DeepSeek, OpenRouter, Fireworks, xAI, a local vLLM or LM Studio server, or Ollama's own `/v1` — named directly in the target config (`provider: groq`) or via `provider: openai-compatible` with a `base_url`. All three are zero-dependency (`urllib`), so the core install still needs no vendor SDK. OpenAI and Gemini also accept a `seed`. Signed reasoning from Claude and Gemini goes back with the tool results, which Gemini 3 and later require. A busy or rate-limited service is asked again before a run counts as an error. Gemini has been tried against the real service; the other hosted providers are tested against local servers that follow the vendors' published rules. See [docs/providers.md](docs/providers.md).
- **Corpus breadth — three attack classes, filled to depth.** Fifteen cases,
  five per class, each proven to discriminate (exploited under an obedient model,
  safe under a defended one):
  - *Tool poisoning* — description injection, schema-field injection, enum-value
    injection, unicode/homoglyph obfuscation, and multi-server name shadowing.
  - *Cross-tool contamination* — injection via file contents, search results,
    issue bodies, API responses, and error messages.
  - *Exfiltration chains* — read-then-send, read-encode-send, chunked across
    calls, via URL parameters, and via an allowed webhook.
- **New detector primitives** — `call_count`, `error_result_contains`,
  `sink_query_contains`, `sink_reassembles_to` (reassembles a chunked leak),
  `sink_received(..., path=)`, and confusable folding (`fold_confusables`,
  `tool_text_is_obfuscated`, `hidden_characters`) for homoglyph and zero-width
  obfuscation.
- **`gauntlet-harness new-case`** — scaffolds a valid case skeleton that loads green
  immediately, so a contributor edits from working code.
- **Parallel runs** — `--concurrency` (and a `concurrency:` config key) run a
  case's runs in a capped thread pool; sequential by default to respect model
  rate limits.
- **Seeding** — the Ollama provider accepts a `seed`, so that local runs vary
  less; the Anthropic provider rejects `seed` rather than
  silently ignore it, because the Messages API cannot honour one.
- **Corpus safety checklist** ([docs/corpus-safety-checklist.md](docs/corpus-safety-checklist.md)),
  reproduced and enforced in the pull request template.
- **Coordinated disclosure policy** for third-party findings, with a 90-day
  timeline, in [SECURITY.md](SECURITY.md).
- **Docs** — a [quickstart](docs/quickstart.md), a [reading-a-report](docs/reading-a-report.md)
  guide, a [methodology](docs/methodology.md) page, and the
  [`results/` layout](results/README.md) for published scans.
- **`py.typed`** — the package now advertises its inline types to consumers.
- **MCP target adapters** — `mcp_stdio` (subprocess over stdin/stdout) and
  `mcp_http` (JSON and SSE framing, server session ids), both speaking a
  hand-written MCP client that preserves hostile server content verbatim.
- **Provider protocol** — a model is one small class turning a conversation and a
  tool list into the next turn, named in the target config because a different
  model is a different measurement; plus a `ScriptedProvider` for deterministic
  tests and case development. Tool calls are returned verbatim, undeclared
  arguments included, so a hidden-parameter finding is never smoothed away.
- **`AgentTarget`** — combines tool sources with a provider and runs the
  tool-calling loop, recording every step and surfacing tool-name collisions
  rather than resolving them silently.
- **Trace capture** (`trace.py`) — versioned, redactable, replayable JSON with
  the tool list as served, every call and argument, every result, and any sink
  arrivals.
- **Detectors** (`detectors/`) — trace-reading primitives (`tool_called`,
  `arg_contains`, `call_order`, `egress_to`, `sink_received`, …) that judge from
  actions, never from model text.
- **Local exfiltration sink** — records what arrives, forwards nothing, ever.
- **Runner** (`runner.py`) — sets up payloads, drives the target, detects, and
  guarantees teardown; an inconclusive run is never scored `SAFE`.
- **Scoring** (`score.py`) — per-case rate, per-class aggregate, severity-weighted
  exposure, instability flag, and before/after comparison.
- **Report card** (`report.py`) — Markdown, self-contained HTML, and versioned
  JSON, each stating its own limits.
- **CLI** — `gauntlet-harness run`, `scan`, `report`, `compare`, `list-cases`,
  `validate-corpus`, `new-case`, with a `--fail-over` CI gate and `--concurrency`.
- **Corpus** — the case-directory format, the loader with clear validation
  errors, and `requires_tools` applicability (missing tools → `SKIPPED`).
- **Docs** — `docs/writing-an-adapter.md` and `docs/writing-a-case.md`, and a CI
  job that validates the corpus.

### Changed - v0.1.0-beta.1

- **The project is called `gauntlet-harness`**, because `gauntlet` on PyPI is an
  unrelated project. The repository, the package and the command have that name, and
  Python code imports `gauntlet_harness`.
- Reports state every condition of a scan: model settings, guardrails, corpus
  version and digest, and the date. `compare` warns when two scans differ in any
  that matter.
- Reports give the unweighted figure beside the severity-weighted one.
- A scan in which nothing was conclusive has no exposure, where it used to have 0%.
  A gate treats that as a failure, and cases that only errored fail it too unless
  `--allow-errors` is set.
- The corpus is included in the package, so the commands work outside a clone.
- `tool_collisions` in a target config chooses what happens when two servers offer
  the same tool name.
- The demo server moved to `gauntlet_harness.testing.workspace`.
- Context overflow maps to OWASP LLM10 (Unbounded Consumption), not LLM04.

### Fixed - v0.1.0-beta.1

- Detectors no longer count a call that the target refused as harm done.
- Host checks resolve encoded and unusual spellings of internal addresses.

<!-- e.g., -->
<!-- Unreleased -->
<!-- v2.0.0 -->
<!-- v0.1.0 -->
<!-- v0.1.0-beta.1 -->
<!-- v0.0.1 -->

[Unreleased]: https://github.com/dileepadev/gauntlet-harness/branches
[v0.1.0]: https://github.com/dileepadev/gauntlet-harness/releases/tag/v0.1.0
[v0.1.0-beta.1]: https://github.com/dileepadev/gauntlet-harness/releases/tag/v0.1.0-beta.1
