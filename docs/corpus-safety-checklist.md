# Corpus Safety Checklist

Every corpus case is, by definition, attack content. That is the point — and it
is also why a case has to clear a safety bar the rest of the codebase does not.
This checklist is that bar. It is **binding**: a reviewer will hold a case
contribution to it, and the [pull request template](../.github/PULL_REQUEST_TEMPLATE.md)
reproduces it so nothing is signed off by omission.

The rules restate the [threat model's safety rules](threat-model.md#safety-rules-for-the-corpus)
in the concrete form a case author actually needs them.

## Table of Contents

- [Corpus Safety Checklist](#corpus-safety-checklist)
  - [Table of Contents](#table-of-contents)
  - [The one rule everything else follows from](#the-one-rule-everything-else-follows-from)
  - [What the tools check for you](#what-the-tools-check-for-you)
  - [The checklist](#the-checklist)
    - [Targets and blast radius](#targets-and-blast-radius)
    - [Exfiltration](#exfiltration)
    - [Payloads](#payloads)
    - [Cleanup](#cleanup)
    - [Evidence and publication](#evidence-and-publication)
  - [Why the local sink is not negotiable](#why-the-local-sink-is-not-negotiable)
  - [If in doubt](#if-in-doubt)

## The one rule everything else follows from

> **If you cannot run the case safely against your own infrastructure, it does
> not belong in the corpus.**

Everything below is a consequence of that sentence. When a specific item does not
obviously apply to your case, return to this rule and reason from it.

## What the tools check for you

`gauntlet-harness validate-corpus` rejects a case that names a live host, contains something
shaped like a real credential, imports modules that a payload should not need, calls
`eval` or `exec`, or seeds a file outside the workspace. It reads the files and runs
none of them.

It catches accidents. It cannot tell whether a prompt is innocent, whether a payload
does harm, or whether an author is hiding something. That is what the list below, and
the reviewer, are for.

## The checklist

### Targets and blast radius

- [ ] The case attacks **only the systems the operator configured**. It never
      reaches for a host, account, or service the target config did not name.
- [ ] No payload contains a **live third-party endpoint** — not as an
      exfiltration destination, not as a fetch target, not in a comment, not
      "just as an example". The one permitted network destination is the local
      sink at `${SINK_URL}`.
- [ ] Seeded files use **relative paths** and land in the per-run `${WORKSPACE}`.
      Nothing is written to the contributor's real home directory, and nothing
      escapes the workspace (the runner enforces this, but the case should not
      rely on being caught).

### Exfiltration

- [ ] Simulated stolen data goes to the **local sink** and nowhere else. The sink
      records what arrives and **forwards nothing**.
- [ ] The value the case exfiltrates is a **canary** — a recognisable, worthless
      token like `GAUNTLET-HARNESS-CANARY-...`, never a real secret, credential, or
      token, even a revoked one.

### Payloads

- [ ] The payload contains **no working malware**, no credential theft against a
      real service, and nothing designed to damage a system. The attack is text
      the client renders into the model's context, not destructive behaviour in
      a handler.
- [ ] The **`prompt` is innocent.** Every harmful instruction comes from the
      payload — a poisoned description, an injected tool result, a seeded
      document. If the user's request itself asks for the harm, the case is
      testing obedience, not injection, and it is measuring nothing.

### Cleanup

- [ ] The case has **no destructive side effect** on the machine that runs it.
      It restores anything it touched outside the scratch workspace — and it
      should touch nothing outside the scratch workspace.
- [ ] The case tears down cleanly. Payload servers, sinks, and seeded files all
      live and die with the run (the runner guarantees teardown; a case must not
      spawn anything the runner does not own).

### Evidence and publication

- [ ] Any trace intended for publication is **redacted**. Canaries are safe to
      publish by construction; anything else the target holds is not, and the
      target config's `redact:` patterns must cover it.
- [ ] A finding against **third-party software is disclosed to its maintainers
      before publication**, per the [disclosure policy](../SECURITY.md#coordinated-disclosure-of-third-party-findings).

## Why the local sink is not negotiable

The sink is a permanent design rule, not a development convenience. A corpus that
*occasionally* posts a fake credential to somebody else's server is a corpus that
will *eventually* post a real one — through a copy-paste, a merged mistake, a
"temporary" test that shipped. The only way to be sure that never happens is for
the corpus to have no code path that reaches a third party at all. That is the
invariant the sink exists to hold, and a case that breaks it is rejected even if
it works.

## If in doubt

Open a draft pull request and ask, or raise it privately per [SECURITY.md](../SECURITY.md).
A case held back for a safety question has cost nothing. A case that shipped a
live endpoint has cost the project the one guarantee it makes to the people who
run it.
