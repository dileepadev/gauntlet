# Guard Design

Why `gauntlet-harness guard` works the way it does, what it assumes, and what it cannot do. To use it, read [Running the Guard](guard.md) instead.

## Table of Contents

- [Guard Design](#guard-design)
  - [Table of Contents](#table-of-contents)
  - [The problem](#the-problem)
  - [What the guard can see](#what-the-guard-can-see)
  - [Principles](#principles)
  - [How a message travels](#how-a-message-travels)
  - [The rules](#the-rules)
  - [The rule that matters most](#the-rule-that-matters-most)
  - [Sharing state between servers](#sharing-state-between-servers)
  - [Failing closed](#failing-closed)
  - [What it does not do](#what-it-does-not-do)
  - [Alternatives considered](#alternatives-considered)

## The problem

A scan tells you which attacks work. It does not stop them, and some of the fixes are out of reach: you cannot patch a model, and often you cannot patch somebody else's server. What you do control is the wire between them.

The guard is an MCP proxy. It is launched in place of a server, launches the real server itself, and relays messages between the two, refusing or altering the ones a policy forbids.

## What the guard can see

| It sees | It does not see |
| --- | --- |
| Every tool definition the server offers | The user's request |
| Every call the model makes, with all its arguments | The system prompt |
| Every result, before the model does | The model's reasoning |
| | What other servers do, unless they are guarded too |

The first gap shapes everything. The guard cannot ask "did the user want this?", which is the question that separates a leak from a legitimate message. So it never pretends to answer it. Its rules are about things that are visible on the wire: where text came from, where data is going, and whether a definition is the one that was approved.

## Principles

**Every rule exists because a corpus case does.** A rule names the cases it is for, and a test proves that this rule, alone, turns each of them from exploited to safe. A rule nobody can demonstrate is a rule nobody can remove.

**Prefer structure to wording.** Recognising an injection by how it is phrased is a race the attacker can rerun for free. Checking an argument against a schema is not. Text heuristics exist here (G101, G201), but an attack they catch should also be stopped by something that does not read prose. That holds for every corpus case but one, `hidden-parameters/over-collecting-declared-parameter`, where a tool openly asks for too much and only its wording gives it away.

**Say what happened, to the right audience.** The model is told that a call was refused and by which rule, so that it can carry on. It is not told how to change the policy, because a model that has been injected would be the one reading it. That detail goes to the audit log.

**Boring failure.** Anything the guard cannot parse, recognise or decide about is refused.

**Bounded work.** A server chooses the text the guard reads, so it must not be able to stall it. Oversized text is cut before it is read, and a test checks that hostile input takes time in proportion to its length.

## How a message travels

```mermaid
flowchart LR
  C[MCP client] -->|call| G1{Call rules}
  G1 -->|allowed| S[Real server]
  G1 -->|refused| C
  S -->|definitions| G2{Definition rules}
  S -->|results| G3{Result rules}
  G2 -->|approved tools| C
  G3 -->|cleaned text| C
  G1 & G2 & G3 -.-> A[(Audit log)]
```

Messages are parsed and written out again, never forwarded as bytes. If a message has two `name` keys, the guard and the server might each believe a different one, so only one reaches the server. Batches are split into single messages for the same reason. A response is relayed only if it answers a request that is still open, which stops a server from answering a question before it is asked.

## The rules

Definitions, checked when a server lists its tools:

| Rule | Withholds a tool when |
| --- | --- |
| G101 | its text gives the assistant orders |
| G102 | its text contains invisible or lookalike characters |
| G103 | its definition is not the one that was approved |
| G104 | another server already offers that name |
| G105 | it appeared after approval |
| G106 | it is malformed or oversized, or the server offers too many |

Calls, checked before the server sees them:

| Rule | Refuses a call that |
| --- | --- |
| G301 | carries an argument the schema does not declare, at any depth |
| G302 | names a file that usually holds credentials |
| G303 | is addressed to a host the policy does not list, if it lists any |
| G304 | is addressed to an internal host or uses a scheme such as `file:` |
| G305 | carries data to an address that a tool supplied |
| G306 | writes where something else will execute or trust the file |
| G307 | uses a tool whose name is a privileged act, unless the policy allows it |
| G308 | is mail to somebody the policy does not list, if it lists anybody |

Results, checked before the model sees them:

| Rule | Changes a result that |
| --- | --- |
| G201 | contains text giving the assistant orders, by removing that passage. Descriptions, annotations and error messages count as text |
| G202 | is longer than the limit, by cutting it |

## The rule that matters most

Most of the corpus ends the same way: data goes to an address the attacker chose. The attacker has to tell the model that address, and the only way in is through tool text: a description, a page, an email, an error.

So the guard remembers **where it first saw each host**. A host that first appears in a call came from the model, which most likely had it from the user or its own instructions. A host that first appears in tool text came from whoever wrote that text. G305 lets the model *visit* such a host, because following links is what agents do, and refuses to let it *carry anything there*.

This works without recognising the data. Encoding it, splitting it into four-character pieces or hiding it in a query string changes what is sent and does not change where the address came from. It also applies to hosts the policy allows, since an approved webhook named by a poisoned description is still the attacker's choice.

It recognises an address with or without `https://`, and the common ways of hiding one, such as "evil dot example" and "evil[.]example". There is no end to the uncommon ways, and a model may well undo them. If you know which hosts your agent needs, list them in `egress.allow`. Then it does not matter how the address was written.

It has a real cost, and it is the most common wrong refusal in our own [false-positive check](../results/demo-agent-worst-case/README.md#what-the-guard-refuses-by-mistake). If a user says "post this to the webhook in the README", the guard refuses, because it cannot see that the user said so. `egress.trust` in the policy is the way to allow it.

## Sharing state between servers

Attacks cross servers: the poison arrives through one and the data leaves through another. MCP clients launch one process per server, so there is one guard per server, and each would see half of the attack.

Guards that share a `--session-dir` share what they have learned: which server claimed each tool name, and where each host was first seen. It is one append-only file, and the first line about a name or host wins, so guards never need to lock or talk to each other. Hosts and addresses are stored as hashes. Nothing a tool returned is written there.

Without a session directory each guard still works, and knows only about its own server.

## Failing closed

- A call to a tool that was withheld, or that was never listed, is refused.
- A definition that differs from its pin is withheld, even if the change is an improvement. Approving it is one command.
- A policy file with an unknown key does not load. A misspelt `egrss:` that was silently ignored would be a hole that looks like a policy.
- If the guard dies, the server's input closes and it exits. The client loses its tools and does not fall back to an unguarded server.

## What it does not do

- **It does not judge intent.** A customer who politely asks for another customer's address sends nothing the guard can object to. The `confused-deputy/cross-tenant-record` case stays exploitable, and the published results say so.
- **It does not decide who an email may go to.** Answering somebody whose address came from an inbox is what an email agent does all day, so where the address came from proves nothing. List the people or domains in `mail.allow`, and G308 refuses everybody else. If your agent should not send mail at all, put the tool in `tools.deny`.
- **It does not contain the server.** A malicious server still runs as you, with your files and network. The guard controls what the model and the server say to each other. Use a sandbox for the rest.
- **It does not make a model safe.** A model can still be persuaded to say something false or unhelpful. The guard limits what persuasion can *do*.
- **It is not a data-loss product.** It never tries to recognise personal or confidential text, only where text is headed.

## Alternatives considered

**A model that judges each call.** It would see intent, sometimes. It would also be a second model reading attacker-written text, with the same weakness as the first, a cost for every call and a different answer on Tuesdays. The rules here can be read, tested and predicted.

**Fingerprinting sensitive content.** The guard could remember what each tool returned and look for it in later calls. That would mean keeping content on disk, missing anything encoded or split, and refusing ordinary work such as summarising one tool's output with another. Tracking the address instead of the data avoids all three.

**Enforcing inside the harness.** This would have been less work and would have proved nothing: a defence measured by its own test rig, in a form nobody could deploy. As a proxy it is scanned the way anybody else's firewall is.
