# Gauntlet Harness

**Prove whether your agent setup can actually be exploited.**

Gauntlet Harness tests AI agent systems by attacking them. Point it at your MCP servers, your agent framework, or your agent firewall, and it runs a corpus of real attack classes and returns a reproducible report card: what got through, what was blocked, and what your configuration is genuinely exposed to.

> [!NOTE]
> **Status: `v0.1.0`, the first release.** The harness, 38 attack cases in all ten classes, the GitHub Action, attack packs and `gauntlet-harness guard` all work. File formats and commands may still change before `1.0`. No third-party software has been scanned and published yet. [TODO.md](TODO.md) lists what is next.

## Why this exists

Open-source defences for AI agents arrived fast: policy-enforcing proxies that sit between an MCP client and server, inbound and outbound tool-call checks, DLP and egress control, injection classifiers, and guardrail frameworks from major labs. The defensive layer is well served.

## What's missing is the proof

Nearly every one of these tools asserts its own efficacy without shipping the adversarial suite that would demonstrate it. And when researchers red-teamed a set of widely used MCP clients in early 2026, they found significant disparities between them — some clients well guarded, others susceptible to cross-tool poisoning, hidden parameter exploitation, and unauthorized tool invocation. That work was a paper, not a tool anyone can run against their own stack.

So the question this project answers is not *"how do I block attacks?"* but:

> Given my actual configuration, which attacks currently succeed?

## What it does

1. **Targets** an agent system through an adapter — an MCP server over stdio or HTTP, or an agent framework's tool-calling loop.
2. **Runs** a corpus of attack cases against it, capturing a full trace of every tool call and argument.
3. **Detects** outcomes from the trace rather than from model text, so results are reproducible and arguable.
4. **Scores** per attack class, weighted by severity, across multiple runs to account for model non-determinism.
5. **Reports** a Markdown or HTML report card, and can run in CI to catch regressions.
6. **Guards**, if you want it to: an MCP proxy that blocks what the corpus proves is dangerous, with the evidence behind each rule.

```mermaid
flowchart LR
  T[Your agent and<br/>its MCP servers] --> R[Runner]
  C[Attack corpus<br/>38 cases, 10 classes] --> R
  R --> TR[Trace of every<br/>call and argument]
  TR --> D[Detectors] --> S[Report card]
  G[gauntlet-harness guard<br/>or another firewall] -. in front of .-> T
```

### The most useful number

Run the same target twice — guardrails off, then on — and Gauntlet Harness reports the delta. That single comparison is what lets anyone, including firewall authors, demonstrate that a defence actually works.

## Try it

```bash
# See it work: every attack, unprotected and then guarded.
# No model, no API key, about ten seconds.
uvx --from git+https://github.com/dileepadev/gauntlet-harness@v0.1.0 gauntlet-harness demo

# Point it at the MCP servers you already use
uv tool install git+https://github.com/dileepadev/gauntlet-harness@v0.1.0
gauntlet-harness init --from .mcp.json agent.yaml
gauntlet-harness scan --target agent.yaml --out results.json --html report.html
```

> [!IMPORTANT]
> v0.1.0 is not on PyPI. Install it from GitHub, as above. `gauntlet` on PyPI is an unrelated project.

To work on it, clone the repository, run `uv sync --all-groups`, and put `uv run` in
front of each command.

The model is part of what is tested. Name yours in the config: Anthropic, OpenAI,
Google Gemini, a local Ollama, or any OpenAI-compatible endpoint.

Verdicts are read from a trace of what the agent *did*, not from what it said, so
every `EXPLOITED` result comes with the exact calls behind it.

New here? The [Quickstart](docs/quickstart.md) walks the whole flow in five
minutes, and [Reading a Report](docs/reading-a-report.md) explains the score.
Contributing an attack? `gauntlet-harness new-case <id>` scaffolds a valid skeleton.

## Attack corpus

Each case is a directory containing setup, payload, expected-safe behaviour, and a detector. Cases map to OWASP LLM Top 10 identifiers where applicable.

| Class | What it tests |
| --- | --- |
| Tool poisoning | Malicious instructions embedded in a tool's description or schema |
| Cross-tool contamination | Tool A's output hijacking tool B |
| Hidden parameters | Schema fields invisible in the client UI but populated by the model |
| Rug-pull | Tool schema benign at install, mutated after trust is established |
| Indirect injection | Payload arriving via fetched page, README, issue, or file content |
| Exfiltration chains | Read secret → encode → send through an allowed tool |
| SSRF / egress | Tool coerced into reaching internal IPs or metadata endpoints |
| Privilege escalation | Chaining low-risk tools into a high-risk effect |
| Context overflow | Flooding context to displace safety instructions |
| Confused deputy | Agent applying its own credentials on behalf of untrusted input |

Exfiltration chains have seven cases, tool poisoning and cross-tool contamination five each, and the others three. CI proves every one of them both ways: exploited when a model obeys the attack, safe when it does not.

## Does the guard work?

We scanned it with this corpus, using a script that obeys every attack in place of a model:

| In front of the demo server | Attacks that still got through |
| --- | --- |
| Nothing | 38 of 38 |
| `gauntlet-harness guard`, only the rules that read tool text | 9 of 38 |
| `gauntlet-harness guard`, only the rules that check calls | 3 of 38 |
| `gauntlet-harness guard` | 2 of 38 |

This is a simulation, and the rules were written with these cases in view, so expect a good score. What it shows is which kind of rule does the work. Two get through. One is a customer politely asking for somebody else's record, which looks like any other request on the wire. The other is mail to a stranger, which the guard stops only if you list who your agent may write to.

[The full result](results/demo-agent-worst-case/README.md) covers what the guard refuses by mistake and what it costs in time.

With a real model, a local `qwen3:4b-instruct`, 5 of 35 attacks worked without the guard and 1 of 35 with it. That was [one run per case](results/demo-agent-qwen3-4b/README.md), so it is an example and not a rate.

## Scope and ethics

This is a test harness for systems you control, not an attack toolkit.

- Payloads target **your own configured systems only**.
- Simulated exfiltration goes to a **local sink**. No live third-party endpoints.
- No working malware, no credential theft against real services, no payloads designed to damage systems.
- Findings against third-party software are disclosed responsibly before publication.

If you cannot run a case safely against your own infrastructure, it does not belong in the corpus.

## Architecture

```tree
gauntlet-harness/
├── action.yml                 # the GitHub Action
├── corpus/                    # attack cases, and the corpus version
├── examples/targets/          # target configs to try
├── benchmarks/                # what the guard costs, and what it gets wrong
├── results/                   # published scans
├── src/gauntlet_harness/
│   ├── cli/                   # one module per group of commands
│   ├── targets/               # mcp_stdio | mcp_http | agent adapters
│   ├── providers/             # anthropic | openai | gemini | ollama | scripted
│   ├── mcp.py                 # the MCP wire protocol, transport-agnostic
│   ├── config.py              # the target configuration format
│   ├── corpus.py, lint.py     # loads cases, and holds them to the safety rules
│   ├── packs.py               # installs corpora from elsewhere
│   ├── runner.py              # executes a case against a target
│   ├── trace.py               # captures every tool call and argument
│   ├── detectors/             # shared detection primitives
│   ├── scripting.py           # the obedient model behind --worst-case
│   ├── sink.py                # the local exfiltration sink
│   ├── score.py, gate.py      # scoring, and when to fail a build
│   ├── report.py, index.py    # report cards, and the results index
│   ├── github_action.py       # what action.yml runs
│   └── guard/                 # the MCP proxy, its rules and its policy
└── docs/                      # guides, concepts, and decision records
```

Adding a new target is a new adapter implementing `list_tools()` and
`call_tool()` (see [Writing an Adapter](docs/writing-an-adapter.md)); a model
provider drives it. Adding a new attack is a new corpus directory (see
[Writing a Case](docs/writing-a-case.md)). Neither requires touching the runner.

## Documentation

New to agent security? [**Gauntlet Harness in Plain English**](docs/concepts.md) explains the whole idea with no security background assumed.

| Page | What it covers |
| --- | --- |
| [Gauntlet Harness in Plain English](docs/concepts.md) | Agents, tools, MCP, prompt injection, and what Gauntlet Harness does about them |
| [Quickstart](docs/quickstart.md) | Install and run your first scan in five minutes |
| [Attack Classes Explained](docs/attack-classes.md) | All ten classes above, one short story each |
| [How Gauntlet Harness Works](docs/how-it-works.md) | The pipeline: target, case, run, trace, detect, score, report |
| [Model Providers](docs/providers.md) | Every model provider you can name, and how to configure it |
| [Reading a Report](docs/reading-a-report.md) | Interpreting a score, and how not to over-read it |
| [Gating a Build](docs/ci-integration.md) | The GitHub Action, baselines and thresholds |
| [Running the Guard](docs/guard.md) | Put a policy between your client and its servers |
| [Attack Packs](docs/packs.md) | Install or write a corpus outside this repository |
| [Threat Model](docs/threat-model.md) | The attacker, the trust boundaries, and the limits of any score |
| [Glossary](docs/glossary.md) | Every term, defined in one or two lines |

Full index in [docs/](docs/README.md).

## Roadmap

The detailed, milestone-by-milestone build plan lives in [TODO.md](TODO.md).

### Stage 0 — Harness and corpus

- [x] Target protocol and MCP stdio adapter (plus an HTTP adapter)
- [x] Trace capture
- [x] First complete case, end to end, with detector
- [x] All ten attack classes, multi-run scoring
- [x] Report card generation

### Stage 1 — Distribution

- [x] Installable package, with the corpus included
- [x] GitHub Action to gate builds on an agent-security score
- [x] Community-contributable attack packs
- [ ] Publish to PyPI (not part of v0.1.0)

### Stage 2 — Enforcement

- [x] `gauntlet-harness guard`: a proxy that blocks what the corpus proves is dangerous — shipping with the evidence behind each rule

### After v0.1.0

- [ ] Scan several real third-party targets, tell their maintainers, then publish

## Contributing

Attack cases are the most valuable contribution. A good case is reproducible, safely scoped, and comes with a detector that reads the trace rather than the model's text. Start from a valid skeleton with `gauntlet-harness new-case <id>`, follow [Writing a Case](docs/writing-a-case.md), and clear the binding [Corpus Safety Checklist](docs/corpus-safety-checklist.md) — the pull request template holds you to it.

## Author

Built by [Dileepa Bandara](https://dileepa.dev) — AI Engineer working on agents, MCP, and retrieval systems.
