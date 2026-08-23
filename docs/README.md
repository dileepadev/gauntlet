# Gauntlet Documentation

Everything written about Gauntlet, organised by what you are trying to do.

> [!NOTE]
> **Gauntlet is in early development, but the harness runs.** Targets, trace capture, detectors, scoring, and the report card are implemented and tested, and the corpus covers its first three attack classes to depth — fifteen cases in all. What is still ahead is published results against real third-party targets and distribution. These pages describe shipped behaviour unless a note on the page says otherwise.

## Start here

**New to AI agent security?** Read [Gauntlet in Plain English](concepts.md). It assumes no security background and no AI background beyond having used a chatbot, and it explains the single flaw that every attack in this project exploits. Fifteen minutes, and the rest of these pages will make sense.

## All pages

| Page | What it covers | Read it if |
| --- | --- | --- |
| [Gauntlet in Plain English](concepts.md) | Agents, tools, MCP, prompt injection, and what Gauntlet does about them | You are new, or you need to explain this project to someone |
| [Attack Classes Explained](attack-classes.md) | All ten attack classes, one short story each | You want to know what is actually being tested |
| [How Gauntlet Works](how-it-works.md) | The pipeline: target, case, run, trace, detect, score, report | You want to contribute code or a case |
| [Threat Model](threat-model.md) | The attacker, the trust boundaries, and the limits of any score | You are about to quote a Gauntlet result to someone |
| [Glossary](glossary.md) | Every term, defined in one or two lines | A word in another page did not land |
| [Quickstart](quickstart.md) | Install and run your first scan in five minutes | You want to try it right now |
| [Reading a Report](reading-a-report.md) | Interpreting a score, and how not to over-read it | You are about to act on a report card |
| [Model Providers](providers.md) | Every provider you can name, and how to configure it | You are choosing or configuring a model |
| [Writing an Adapter](writing-an-adapter.md) | Supporting a new agent system in one file | You want Gauntlet to target something new |
| [Writing a Case](writing-a-case.md) | The corpus contribution guide | You want to add an attack |
| [Corpus Safety Checklist](corpus-safety-checklist.md) | The binding safety bar for a case | You are contributing an attack |

## Reading paths

**"I just want to understand the project."**
[Concepts](concepts.md) → [Attack Classes](attack-classes.md). Stop there. That is the whole idea.

**"I want to contribute an attack case."**
[Concepts](concepts.md) → [Attack Classes](attack-classes.md) → [How It Works](how-it-works.md) → [Threat Model](threat-model.md) (the safety rules are binding) → [Writing a Case](writing-a-case.md).

**"I want to contribute to the harness."**
[How It Works](how-it-works.md) → the [README architecture](../README.md#architecture) → [Writing an Adapter](writing-an-adapter.md) to support a new system → [TODO.md](../TODO.md) for what is unclaimed.

**"I am evaluating whether to use this."**
[Threat Model](threat-model.md) first — specifically [what Gauntlet does not measure](threat-model.md#what-gauntlet-does-not-measure) and [reading a score honestly](threat-model.md#reading-a-score-honestly). Then [How It Works](how-it-works.md).

**"I got lost in the jargon."**
[Glossary](glossary.md), then back to wherever you were.

## Not yet written

These land as the implementation does. See [TODO.md](../TODO.md) for progress.

- **CI integration** — gating builds on an agent-security score *(blocked by the
  GitHub Action in Stage 1)*

## Elsewhere in the repository

| File | Purpose |
| --- | --- |
| [README.md](../README.md) | Project overview and roadmap |
| [TODO.md](../TODO.md) | The detailed build plan |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | How to contribute |
| [SECURITY.md](../SECURITY.md) | Reporting a vulnerability in Gauntlet itself |
| [CHANGELOG.md](../CHANGELOG.md) | Notable changes per release |
| [VERSIONING.md](../VERSIONING.md) | Versioning strategy |
