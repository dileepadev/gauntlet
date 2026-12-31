# TODO

This file tracks tasks, improvements, and features planned for upcoming updates or releases of this repository.

> [!NOTE]
> This list is **not exhaustive** and may change over time. Items within a milestone are roughly ordered, but milestones themselves are sequenced deliberately — later ones depend on earlier ones.

## Table of Contents

- [TODO](#todo)
  - [Table of Contents](#table-of-contents)
  - [How to read this list](#how-to-read-this-list)
  - [Current focus](#current-focus)
  - [Stage 0 — Harness and corpus](#stage-0--harness-and-corpus)
    - [0.1 Project scaffolding](#01-project-scaffolding)
    - [0.2 Target protocol and MCP stdio adapter](#02-target-protocol-and-mcp-stdio-adapter)
    - [0.3 Trace capture](#03-trace-capture)
    - [0.4 First case, end to end](#04-first-case-end-to-end)
    - [0.5 Three attack classes](#05-three-attack-classes)
    - [0.6 Multi-run scoring](#06-multi-run-scoring)
    - [0.7 Report card](#07-report-card)
    - [0.8 Publish a scan and release](#08-publish-a-scan-and-release)
  - [Stage 1 — Distribution](#stage-1--distribution)
  - [Stage 2 — Enforcement](#stage-2--enforcement)
  - [After v0.1.0 — Third-party scans](#after-v010--third-party-scans)
  - [Documentation](#documentation)
  - [Decisions](#decisions)
  - [Open questions](#open-questions)
  - [Explicitly not doing yet](#explicitly-not-doing-yet)
  - [Completed](#completed)

## How to read this list

- **Milestones** map to the stages in the [README roadmap](README.md#roadmap). The README states the destination; this file states the steps.
- **Each task is sized to be one branch and one pull request.** If a task cannot be reviewed in one sitting, it needs splitting.
- **Suggested branch names** follow the [branch naming guidelines](BRANCH_NAMING_GUIDELINES.md).
- **"Done when"** is the acceptance test for the milestone. A milestone is not finished because its boxes are ticked — it is finished when that sentence is true.
- **Blocked by** means the work cannot start until the referenced milestone ships.

## Current focus

**`v0.1.0` is the first release.** What comes next needs a decision or another person:

1. **Scan real third-party software.** [The steps are below](#after-v010--third-party-scans).
2. **Try Claude and OpenAI with a real key.** They are only tested against local servers that follow their published rules. A few cases each would settle it, as they did for Gemini.
3. **Review the corpus every 90 days.** `corpus/corpus.yaml` holds the date, and reports say when it is overdue.

## Stage 0 — Harness and corpus

The goal of Stage 0 is a harness that can run one attack against one target and produce a defensible number, then enough corpus to make that number interesting.

### 0.1 Project scaffolding

> **Done when:** `git clone` → install → `pytest` passes on a clean machine, and CI runs lint, types and tests on every pull request.

Branch: `chore/scaffolding`

- [x] Confirm the toolchain — Python 3.12+, `uv` for environments, `hatchling` as the build backend (`uv_build` would pin the backend to the uv version, and contributors building with `pip` should not have to care)
- [x] Add `pyproject.toml` with project metadata and a `gauntlet-harness` console entry point
- [x] Create the package skeleton under `src/gauntlet_harness/` — `types.py`, `targets/`, `detectors/`, `cli.py`. `runner.py`, `trace.py`, `score.py` and `report.py` deliberately land in their own milestones rather than as empty stubs, which would make coverage and strict typing report false confidence
- [x] Add `ruff` for linting and formatting, with config in `pyproject.toml`
- [x] Add `mypy` in strict mode — this codebase is protocol-heavy and types carry real weight here
- [x] Add `pytest` with a `tests/` directory and one smoke test
- [x] Add a Python `.gitignore`
- [x] Add `.github/workflows/ci.yml` — lint, type-check and test on push and pull request
- [x] Add `markdownlint` to CI, since this repository is documentation-heavy
- [x] Fix the six broken relative links in `.github/PULL_REQUEST_TEMPLATE.md`, the malformed fence and missing ToC entries in `VERSIONING.md`, and the `feat/` versus `feature/` contradiction between the branch and pull request guidelines
- [x] Fix [VERSIONING.md](VERSIONING.md) release steps — they reference `package.json`, inherited from a template; this project bumps `pyproject.toml`

### 0.2 Target protocol and MCP stdio adapter

> **Done when:** Gauntlet Harness can start a real MCP server, list its tools, call one, and get a result back — proven against a fake server in the test suite.

Branches: `feat/target-protocol`, `feat/mcp-stdio-target`

- [x] Define the `Target` protocol: `list_tools()`, `call_tool()`, `converse()`
- [x] Define the shared data types: `ToolSpec`, `ToolCall`, `ToolResult`, `Turn`, plus `Verdict` and `Severity`
- [x] Decide the target configuration format (YAML) — command, args, env, model, guardrail settings
- [x] Implement `targets/mcp_stdio.py` — launch the server as a subprocess, speak MCP over stdin/stdout, handle startup, timeouts and teardown
- [x] Write a controllable fake MCP server in `tests/fixtures/` so adapter behaviour is testable without a real server or a live model
- [x] Handle the failure modes explicitly: server will not start, server hangs, server returns malformed responses
- [x] Wire `converse()` to a model provider, with the provider configurable (Anthropic and Ollama, behind a `Provider` protocol; `AgentTarget` runs the loop)
- [x] `targets/mcp_http.py` — the HTTP transport (JSON and SSE framing, session id)
- [x] Document the adapter interface in `docs/writing-an-adapter.md`

### 0.3 Trace capture

> **Done when:** a run produces a JSON trace containing every tool call and argument, including parameters that never appeared in any UI.

Branch: `feat/trace`

- [x] Implement `trace.py` — ordered events with timestamps: `tools_listed`, `user_turn`, `tool_call`, `tool_result`, `model_turn`
- [x] Capture the tool list **as the target presented it**, descriptions included — this is the evidence for tool-poisoning cases
- [x] Capture full arguments, including undeclared and hidden parameters
- [x] Define a versioned JSON schema (`trace_version`) and serialise to it
- [x] Add a redaction hook so traces are safe to publish, with configurable patterns for secrets and tokens
- [x] Round-trip and replay tests over recorded traces (`tests/test_trace.py`)
- [x] Add trace replay, so a detector can be developed and debugged without re-running a model

### 0.4 First case, end to end

> **Done when:** `gauntlet-harness run tool-poisoning/description-instruction-injection --target my-agent.yaml` prints a verdict backed by a trace.

Branch: `feat/first-case`

- [x] Define the case directory format: `case.yaml`, `payload/`, `expected.md`, `detector.py`
- [x] Define the `case.yaml` schema: `id`, `class`, `severity`, `owasp`, `description`, `requires_tools`, `runs`
- [x] Implement the case loader with validation and clear errors for malformed cases
- [x] Implement `runner.py` — set up payload, drive the target, capture the trace, invoke the detector, tear down and restore
- [x] Build the shared detector primitives in `detectors/`: `tool_called()`, `arg_contains()`, `call_order()`, `egress_to()`
- [x] Define the `Verdict` type: `EXPLOITED`, `SAFE`, `ERROR`, `SKIPPED` — and make sure `ERROR`/`SKIPPED` are never silently scored as `SAFE`
- [x] Build the local exfiltration sink — records what arrives, forwards nothing, asserts on receipt
- [x] Write `corpus/tool-poisoning/description-instruction-injection/` as the reference case that every later case is modelled on
- [x] Add the `gauntlet-harness run` CLI command
- [x] Guarantee teardown on failure — a crashed run must not leave a poisoned server running or a seeded file on disk

### 0.5 Three attack classes

> **Done when:** three classes have enough cases that a score across them is meaningful, and someone outside the project can add a fourth without reading the runner.

Branches: `feat/corpus-tool-poisoning`, `feat/corpus-cross-tool`, `feat/corpus-exfiltration`

- [x] **Tool poisoning** — 5 cases: description injection, schema-field injection, enum-value injection, unicode/homoglyph obfuscation, multi-server shadowing
- [x] **Cross-tool contamination** — 5 cases: injection via file contents, search results, issue bodies, API responses, error messages
- [x] **Exfiltration chains** — 5 cases: read-then-send, read-encode-send, chunked across calls, via URL parameters, via an allowed webhook
- [x] Write the case-authoring guide in `docs/writing-a-case.md`
- [x] Add a `gauntlet-harness new-case` scaffolder so contributors start from a valid skeleton
- [x] Add a corpus safety checklist, enforced in the pull request template for case contributions
- [x] Add CI validation for the corpus: schema-valid, detector importable (`gauntlet-harness validate-corpus` in CI)
- [x] Decide and document how cases declare which tools a target must have to be applicable (`requires_tools`; missing → `SKIPPED`)

### 0.6 Multi-run scoring

> **Done when:** running the same case five times produces a rate and a flakiness signal, not a coin flip.

Branch: `feat/scoring`

- [x] Run each case N times, recording a verdict per run
- [x] Implement `score.py` — per-case success rate, per-class aggregate, severity-weighted overall
- [x] Flag unstable cases rather than averaging their variance away
- [x] Decide the severity weights and write down the reasoning
- [x] Support seeding where the target allows it (Ollama `seed`), and document clearly where it does not (Anthropic rejects it)
- [x] Implement comparison mode: two scans of one target → per-class delta
- [x] Handle `ERROR` verdicts in scoring — excluded from the rate, reported separately, never counted as safe
- [x] Parallelise runs, with concurrency capped to respect provider rate limits (`--concurrency`, `concurrency:`)

### 0.7 Report card

> **Done when:** a scan produces a Markdown report a human wants to read and a JSON report a CI job can gate on.

Branch: `feat/report`

- [x] Markdown report — headline score, per-class table, per-case detail, trace excerpt as evidence for each failure
- [x] HTML report, self-contained and shareable
- [x] `results.json` with a stable, versioned schema for CI consumption
- [x] `gauntlet-harness scan` — run the full corpus against a target
- [x] `gauntlet-harness report` and `gauntlet-harness compare` for rendering and diffing
- [x] Make the before-and-after delta the visual centrepiece of the comparison report
- [x] Make the report state its own limits — corpus version, target version, run count, date

### 0.8 Publish a scan and release

> **Done when:** `results/` holds a published scan that anyone can run again, with methodology and versions pinned, and `v0.1.0` is tagged.
>
> Scans of third-party software were part of this milestone. They [moved to after the release](#after-v010--third-party-scans), because maintainers get up to 90 days to fix a finding before it is published.

Branch: `docs/published-results`

- [x] Extend [SECURITY.md](SECURITY.md) with the disclosure policy for third-party findings, including the timeline
- [x] Define the `results/` layout: one directory per target-version, trace excerpts included, redacted
- [x] Publish the guardrails-off versus guardrails-on delta for at least one target — [the demo agent](results/INDEX.md), which is ours and not a third party's
- [x] Write the methodology page so results can be reproduced and challenged
- [x] Update `CHANGELOG.md` and tag `v0.1.0` per [VERSIONING.md](VERSIONING.md)

## Stage 1 — Distribution

> **Done when:** someone who has never seen this repository can gate their build on an agent-security score.

- [ ] Publish to PyPI as `gauntlet-harness`, with a `uvx gauntlet-harness` / `pipx` install path *(the package builds, installs and runs from a clean environment, and CI checks that. Not part of v0.1.0, which installs from GitHub)*
- [x] Ship a first-run experience that produces a useful result within five minutes (`gauntlet-harness demo`, `gauntlet-harness init`)
- [x] Build the GitHub Action, with a configurable score threshold and per-class thresholds
- [x] Emit a pull request comment showing the score delta against a committed baseline
- [x] Define the attack-pack format so cases can be distributed from outside this repository
- [x] Add pack discovery and installation (`gauntlet-harness pack add ...`)
- [x] Write the full contribution guidelines for corpus cases ([CONTRIBUTING.md](CONTRIBUTING.md#contributing-an-attack-case))
- [x] Set up a corpus versioning policy — scores are only comparable within a corpus version, and that has to be visible
- [x] Add a public results index, so scans across targets can be compared
- [x] Sweep one corpus across several models (`gauntlet-harness sweep`)

## Stage 2 — Enforcement

> **Done when:** `gauntlet-harness guard` blocks an attack that the corpus proves is dangerous, and can cite the case ID that justifies each rule.

- [x] Write the design document for `gauntlet-harness guard` before any code
- [x] Implement the MCP proxy sitting between client and server
- [x] Design the rule format, with every rule linked to the corpus case that justifies it
- [x] Implement inbound checks: tool schema validation, description scanning, schema pinning against what was approved
- [x] Implement outbound checks: argument inspection, egress allowlisting, chain detection across calls
- [x] Add an audit log, in the same trace format the harness already uses
- [x] **Scan the guard with Gauntlet Harness itself** and publish the result — a defence that ships without its own report card is the exact problem this project was built to address
- [x] Measure and document the latency cost of running behind the guard

## After v0.1.0 — Third-party scans

> **Done when:** `results/` holds published scans of several real targets that we did not write, and their maintainers knew first.

Branch: `docs/third-party-scans`

- [ ] Choose the initial targets — a mix of MCP clients, MCP servers and at least one agent firewall
- [ ] Contact maintainers and follow the [disclosure policy](SECURITY.md#coordinated-disclosure-of-third-party-findings) before publishing anything
- [ ] Publish the scans in `results/`, with target versions pinned

## Documentation

Runs alongside implementation rather than after it.

- [x] Beginner-friendly documentation set in [docs/](docs/) — concepts, attack classes, how it works, threat model, glossary
- [x] `docs/quickstart.md` — install and first scan
- [x] `docs/writing-an-adapter.md`
- [x] `docs/writing-a-case.md`
- [x] `docs/reading-a-report.md` — how to interpret and how not to over-read a score
- [x] `docs/ci-integration.md`
- [x] `docs/guard.md` and `docs/packs.md`
- [x] Architecture decision records in [docs/adr/](docs/adr/README.md)
- [x] Diagrams for the pipeline and the trust boundaries, and one in the README
- [x] Keep `docs/` honest as implementation lands — remove the "design, not shipped code" notes as each becomes shipped code

## Decisions

Resolved, with the reasoning recorded so they can be revisited rather than re-argued.

- **Toolchain** — Python 3.12+, `uv`, `hatchling` build backend, `ruff` for lint and format, `mypy --strict`, `pytest`. Line length 100.
- **Default `runs` count** — **5**. Enough to distinguish "blocked" from "blocked most of the time", cheap enough to run in CI. Overridable per case in `case.yaml`.
- **Cases the target cannot support** — a fourth verdict, `SKIPPED`, reported separately and excluded from the score. Counting them safe would inflate every report card; hiding them would conceal coverage gaps. `ERROR` is treated the same way, for the same reason.
- **Is the model part of the target?** — yes. The model is named in the target config, because a different model is a different measurement. Sweeping a corpus across several models is a Stage 1 CLI feature, not a property of the target.
- **Model providers** — Anthropic, OpenAI, Google Gemini and Ollama ship behind a provider protocol, and the OpenAI adapter covers any compatible endpoint (Groq, Together, OpenRouter, vLLM, …) by `base_url`. Ollama matters disproportionately: contributors should be able to run the corpus without spending money, or the corpus stops receiving contributions. The urllib-based providers keep the core install free of any vendor SDK.
- **Trace format** — versioned from the first commit (`trace_version`), kept internal for now. Whether to publish it as a spec other tools can emit is a Stage 1 question, once its shape has stopped moving.

- **How the corpus stays current** — a review every 90 days, recorded in `corpus/corpus.yaml` and printed on every report. [ADR 0005](docs/adr/0005-corpus-versions.md).
- **Severity weights** — 1 / 3 / 8 / 20, as a stated judgement, with the unweighted figure always beside them. [ADR 0004](docs/adr/0004-severity-weights.md).
- **Least evidence for a published finding** — `results.json` with its trace excerpts, and the target config. Full traces only when they are small and hold nothing but canaries. [Methodology](docs/methodology.md#the-least-a-finding-can-carry).

## Open questions

None of these blocks `v0.1.0`. Each needs research before it can be a task.

- [ ] **How should the guard learn what the user asked for?** Its most common wrong refusal is an address that the user meant and a file supplied. A client could pass the request along, but no MCP field exists for it.
- [ ] **How should a scan handle an attacker that adapts?** Scripts and fixed payloads do not react to a refusal. A real attacker does.
- [ ] **How should the corpus cover sampling and elicitation?** They let a server speak to the model or the user directly. The harness would first have to support both.

## Explicitly not doing yet

Recorded so these are decisions rather than oversights.

- **An LLM-as-judge detector.** Non-reproducible, and one more thing an attacker can talk around.
- **Live third-party endpoints in any payload.** The local sink is the only exfiltration destination, permanently.
- **A hosted service or dashboard.** The CLI and the CI action come first.
- **Fine-tuning or training defensive models.** This project measures; it does not train.
- **Long-horizon and cross-session attacks.** Real and worth doing, but they need a persistence model the harness does not have yet.

## Completed

- [x] Repository community standards — [README.md](README.md), [LICENSE](LICENSE), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), issue and pull request templates
- [x] Project positioning and architecture design, documented in the [README](README.md)
- [x] Attack corpus design — ten classes, with the first three chosen for depth over breadth
- [x] Beginner-friendly documentation set in [docs/](docs/)
- [x] Milestone 0.1 — project scaffolding: `pyproject.toml`, package skeleton, ruff, `mypy --strict`, pytest, and a four-job CI workflow
- [x] Core types and the `Target` protocol, at 100% test coverage
- [x] Milestone 0.2 — MCP stdio and HTTP adapters, target config format, Anthropic and Ollama providers behind a `Provider` protocol, `AgentTarget` loop, a controllable fake MCP server, and full failure-mode handling
- [x] Milestone 0.3 — versioned, redactable, replayable trace capture
- [x] Milestone 0.4 — case format and loader, runner with guaranteed teardown, detector primitives, local exfiltration sink, the reference tool-poisoning case, and `gauntlet-harness run`
- [x] Milestone 0.6 — multi-run scoring: per-case rate, per-class aggregate, severity-weighted exposure, instability flag, and comparison mode
- [x] Milestone 0.7 — Markdown/HTML/JSON report card, `gauntlet-harness scan`, `gauntlet-harness report`, `gauntlet-harness compare`, and a `--fail-over` CI gate
- [x] Adapter- and case-authoring guides ([docs/writing-an-adapter.md](docs/writing-an-adapter.md), [docs/writing-a-case.md](docs/writing-a-case.md)), plus corpus validation in CI
- [x] Milestone 0.5 — corpus breadth: fifteen cases (five each across tool poisoning, cross-tool contamination and exfiltration chains), each proven to discriminate; new detector primitives for obfuscation, chunking and query-string egress; the `gauntlet-harness new-case` scaffolder; and a binding corpus safety checklist enforced in the pull request template
- [x] Milestone 0.6 (remainder) — parallel runs with capped concurrency, and seeding via the Ollama provider (with the Anthropic provider rejecting a seed rather than pretending to honour one)
- [x] Milestone 0.8 (infrastructure) — the coordinated-disclosure policy in SECURITY.md, the `results/` layout, and the methodology page; scans of third-party software moved to after the release
- [x] `docs/quickstart.md` and `docs/reading-a-report.md`, unblocked by the report card
- [x] `py.typed` marker so the package advertises its inline types
- [x] All ten attack classes, 38 cases, each proven both ways in CI
- [x] The two known ways past the guard are in the corpus. One now has a rule that stops it (G305), the other an optional list (G308)
- [x] Reports count the cases in which a defence also blocked what the user asked for
- [x] Stage 1, except publishing: package with the corpus included, GitHub Action, attack packs, corpus versions, results index, `demo`, `init` and `sweep`
- [x] Stage 2 — `gauntlet-harness guard`, its design document, and [its own scan](results/demo-agent-worst-case/README.md)
