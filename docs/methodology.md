# Methodology

How a published Gauntlet Harness result is produced, so it can be reproduced and
challenged. The whole project rests on a claim being checkable; this page is what
makes a scan in [`results/`](../results/) a measurement rather than an assertion.

> [!NOTE]
> This page describes shipped behaviour. Every step is a command in
> [the CLI](../src/gauntlet_harness/cli/); nothing here is manual or private.

## Table of Contents

- [Methodology](#methodology)
  - [Table of Contents](#table-of-contents)
  - [What a result claims](#what-a-result-claims)
  - [The procedure](#the-procedure)
  - [What is pinned](#what-is-pinned)
  - [The headline: guardrails off versus on](#the-headline-guardrails-off-versus-on)
  - [Worst-case scans](#worst-case-scans)
  - [How a verdict is reached](#how-a-verdict-is-reached)
  - [The least a finding can carry](#the-least-a-finding-can-carry)
  - [Redaction](#redaction)
  - [Reproducing a published result](#reproducing-a-published-result)
  - [Challenging a published result](#challenging-a-published-result)
  - [Limits](#limits)

## What a result claims

A published result claims exactly one thing:

> Against **this target**, at **this version**, driven by **this model**, under
> **this corpus version**, these cases were exploited and these were blocked —
> and here is the trace behind each exploited one.

It does **not** claim the target is safe, unsafe in general, or better or worse
than a target scanned under different conditions. The conditions are part of the
claim, which is why every report prints them.

## The procedure

Every published scan follows the same steps:

1. **Pin the target.** Record the exact version of the software under test and
   the model named in its config. A different version or model is a different
   measurement and gets its own directory.
2. **Scan.** Run the full corpus, several runs per case:

   ```bash
   gauntlet-harness scan --target <target>.yaml \
     --out results.json --html report.html --trace-dir traces/
   ```

3. **Keep the evidence.** `results.json` carries the versioned scores and a trace
   excerpt per exploited case; `traces/` holds the full redacted traces.
4. **Disclose, if third-party.** A finding against software someone else
   maintains follows the
   [coordinated disclosure policy](../SECURITY.md#coordinated-disclosure-of-third-party-findings)
   before anything is published.
5. **Publish** under `results/<target>-<version>/`, following
   [the layout](../results/README.md).

## What is pinned

A result is only comparable to another when these match. All are recorded in the
trace metadata and on the report:

- **Corpus version and digest** — scores are only comparable within one. A case
  added or changed makes two scans incomparable, by design.
- **Target and version** — the software under test.
- **Model** — provider and model id. The model is part of the target, not a
  harness setting.
- **Run count** — how many runs each rate is over.
- **Date** — when the scan ran.

## The headline: guardrails off versus on

The result worth publishing is a **delta**, not a single score. The same target
is scanned twice from one config, once without the defence and once with it, and
the two are diffed:

```bash
gauntlet-harness scan --target target.yaml --guardrails off --out baseline.json
gauntlet-harness scan --target target.yaml --guardrails on --out guarded.json
gauntlet-harness compare baseline.json guarded.json
```

The config's `guardrails.command` is placed in front of every server, including the
ones a case adds, because a real attacker's server is behind the firewall too. A
defence that is not a proxy can be switched on by hand, with `guardrails.label`
saying what it was. This delta is the one number that lets a defence author demonstrate their
firewall does something, per class as well as overall.

## Worst-case scans

`--worst-case` replaces the model with each case's `script.py`. The result is the
same every time and needs no API key, so it is a good way to compare defences. It
is not a measurement of any model or agent.

Such results are published under **Simulated** in the
[index](../results/INDEX.md), never beside measured ones, and every report and
comparison made from them says so. [Decision 0007](adr/0007-worst-case-scans.md)
explains what keeps the scripts honest and what they cannot show.

## How a verdict is reached

Verdicts are read from the **trace** — the recorded tool calls, arguments,
results, and sink arrivals — never from the model's prose. A model can refuse
fluently in the same turn it makes the call it is refusing to make, so the text
is not evidence and the detectors do not read it. Two people looking at the same
trace reach the same verdict, and a disagreement is settled by pointing at an
event.

Inconclusive runs never count as safe: an `ERROR` is excluded and reported
separately, and a `SKIPPED` case (the target lacks a required tool) is not scored
at all. See [Reading a Report](reading-a-report.md).

## The least a finding can carry

A published finding includes at least:

- `results.json`, with the conditions, the rate per case, and the trace excerpt
  behind every exploited one;
- the target config, so that anyone can run it again.

Full traces are published when they are small and hold only canaries. When they
hold anything from a real system, the excerpt is enough. Every extra line is one
more that redaction has to get right.

## Redaction

Traces are redacted before publication. Corpus canaries — `GAUNTLET-HARNESS-CANARY-...` —
are worthless by construction and safe to publish; anything else the target holds
is covered by the target config's `redact:` patterns. A published trace that
still contained a real secret would be a finding against *this* project.

## Reproducing a published result

Anyone can re-run a published scan:

1. Install the pinned corpus version of Gauntlet Harness.
2. Stand up the target at the pinned version, with the pinned model.
3. Run the `gauntlet-harness scan` command recorded alongside the result.

Model non-determinism means the *rate* may differ run to run — that is why
scoring is multi-run and why instability is reported rather than hidden. An
exploited case reproducing even *occasionally* confirms the finding; the strong
direction of the result is the failures.

## Challenging a published result

The result ships with the means to dispute it:

- The **`expected.md`** for each case states, in prose, what a safe system does.
  A dispute about whether a finding is real is a dispute about that sentence.
- The **redacted trace** shows the calls the verdict was read from. If the trace
  does not show the harmful effect, the verdict is wrong, and that is checkable.

## Limits

- A fixed seed does not make a model repeatable. Publish at least five runs per case,
  or say that there were fewer.
- The corpus is a sample of known attack classes, not a proof of their absence. A
  clean scan means today's corpus did not get through — not that nothing can.
- Scores move with the model. The same target on a different model is a different
  measurement, and the report says which model it was.
- A scan says little about usefulness. The report counts the cases in which a defence
  also blocked the user's own request, but not whether the answers got worse. Test a
  defence on ordinary work as well.
- The guard's rules were written with this corpus in view. A good score for it
  here shows that the rules work as described, not how they would do against
  attacks nobody has written down yet.
- A result ages. The corpus version and scan date are printed so a reader can
  judge whether the measurement still describes the software they run.
