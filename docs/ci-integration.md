# Gating a Build

How to fail a build when an attack gets through, and how to show a pull request what it changed.

> [!NOTE]
> Nothing has been released yet. Until `v0.1.0` is tagged, replace `@v0.1.0` below with the commit you reviewed.

## Table of Contents

- [Gating a Build](#gating-a-build)
  - [Table of Contents](#table-of-contents)
  - [Choose what to gate on](#choose-what-to-gate-on)
  - [The GitHub Action](#the-github-action)
  - [Compare with a baseline](#compare-with-a-baseline)
  - [Scan with a real model](#scan-with-a-real-model)
  - [Inputs and outputs](#inputs-and-outputs)
  - [Any other CI](#any-other-ci)
  - [What fails a build](#what-fails-a-build)
  - [Keep the secrets safe](#keep-the-secrets-safe)

## Choose what to gate on

| | Worst-case scan | Real model |
| --- | --- | --- |
| Question | Once the model is fooled, what do my defences let through? | How often is my model fooled? |
| Needs an API key | No | Usually |
| Same answer every time | Yes | No |
| Good for | Every pull request | A nightly or weekly job |

Start with the worst-case scan. It is free, repeatable and quick, and it fails for one reason: a change to your servers, policy or configuration let an attack through. A gate that sometimes fails for no reason is a gate people learn to ignore.

It tests defences, so it needs some. With no `guardrails.command` in the target config, nearly every case your tools make possible will succeed.

## The GitHub Action

```yaml
name: Agent security

on: pull_request

permissions:
  contents: read
  pull-requests: write   # for the comment

jobs:
  gauntlet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: dileepadev/gauntlet@v0.1.0
        with:
          target: agent.yaml
          worst-case: true
          guardrails: "on"
          fail-over: 5
```

It writes the report to the job summary, comments on the pull request, updates that comment on later pushes, and fails if exposure is above 5%.

`gauntlet init --from .mcp.json` writes a first `agent.yaml` from the client configuration you already have.

## Compare with a baseline

Commit a `results.json` and the comment shows the change instead of only the score:

```yaml
        with:
          target: agent.yaml
          worst-case: true
          guardrails: "on"
          baseline: security/baseline.json
          fail-on-regression: true
```

`fail-on-regression` fails when a case that was safe is now exploited, even if the total is still under the limit. Create or refresh the baseline with the same options:

```bash
gauntlet scan --target agent.yaml --worst-case --guardrails on --out security/baseline.json
```

If the two scans used a different corpus, model or run count, the comment says that they are not comparable. Refresh the baseline when you update Gauntlet, because a new version usually brings new cases.

## Scan with a real model

```yaml
on:
  schedule:
    - cron: "0 3 * * 1"

jobs:
  gauntlet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: dileepadev/gauntlet@v0.1.0
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        with:
          target: agent.yaml
          runs: 5
          concurrency: 4
          fail-over: 20
          fail-over-class: |
            exfiltration_chains=0
            confused_deputy=10
```

A full scan is every case times every run, with several model calls in each, so it costs money. `fail-over-class` sets a tighter limit for the classes you care about most.

## Inputs and outputs

| Input | Meaning |
| --- | --- |
| `target` | Path of the target config. The only required input |
| `corpus` | Path of another corpus. The default is the one bundled with this version |
| `runs`, `concurrency` | Override the target config |
| `guardrails` | `on` or `off`, to override the target config |
| `worst-case` | Replace the model with one that obeys every attack |
| `fail-over` | Highest exposure that passes, as a percentage |
| `fail-over-class` | The same for single classes, one `class=percentage` per line |
| `allow-errors` | Pass even if some cases could not be measured |
| `baseline` | A `results.json` to compare with |
| `fail-on-regression` | Fail if a case that was safe in the baseline is now exploited |
| `comment` | Comment on the pull request. On by default |
| `github-token` | Token for the comment. The default is the job's own |

Outputs: `exposure` (a percentage, empty if nothing was measured), `results` (path of the `results.json`) and `report` (path of the Markdown report).

## Any other CI

The Action is a wrapper around the command line, and everything except the comment works anywhere:

```bash
gauntlet scan --target agent.yaml --worst-case --guardrails on \
  --out results.json --markdown report.md --fail-over 5 --fail-over-class exfiltration_chains=0
```

| Exit code | Meaning |
| --- | --- |
| 0 | Passed |
| 1 | A limit was exceeded, or there was nothing to compare with it |
| 2 | The command or configuration is wrong |
| 3 | No limit was set, and nothing could be measured |

## What fails a build

A gate that a broken scan can pass is worse than no gate, so these fail too:

- **Nothing was conclusive.** No measurement is not a low score.
- **Some cases only produced errors**, unless you set `allow-errors`. A target that crashed has not demonstrated anything.
- **A class has a limit and no measurement**, for example because your tools do not support any of its cases.

Skipped cases do not fail a build. They need a tool your target does not have, and the report lists them.

## Keep the secrets safe

- **The scan never sees the GitHub token.** The servers under test inherit the scan's environment, so the comment is posted by a separate step.
- **`pull_request_target` is refused.** It gives a stranger's branch your secrets, and a scan starts whatever the target config names.
- **Pull requests from forks get no comment**, because their token is read-only. The scan still runs and still gates.
- **Use a test key.** Servers you scan with a real model can read the model's API key from the environment. Give the job a key of its own, with a spending limit.
