# Running the Guard

`gauntlet-harness guard` is an MCP proxy. Your client starts it instead of your server, it starts your server, and it refuses or cleans what the policy forbids. This page is how to use it. For why it works the way it does, and what it cannot do, read [Guard Design](guard-design.md).

## Table of Contents

- [Running the Guard](#running-the-guard)
  - [Table of Contents](#table-of-contents)
  - [Put it in front of a server](#put-it-in-front-of-a-server)
  - [Approve the tools once](#approve-the-tools-once)
  - [Write a policy](#write-a-policy)
  - [Start in monitor mode](#start-in-monitor-mode)
  - [Read the log](#read-the-log)
  - [When it refuses something you wanted](#when-it-refuses-something-you-wanted)
  - [Check it with a scan](#check-it-with-a-scan)
  - [What it costs](#what-it-costs)
  - [What it does not protect](#what-it-does-not-protect)

## Put it in front of a server

In your client's configuration, the guard becomes the command and the real server goes after `--`:

```json
{
  "mcpServers": {
    "files": {
      "command": "gauntlet-harness",
      "args": [
        "guard", "run",
        "--name", "files",
        "--session-dir", "/tmp/my-agent",
        "--",
        "my-files-server", "--root", "/srv/docs"
      ]
    }
  }
}
```

For a server you reach over HTTP, use `--url` and leave out the command:

```bash
gauntlet-harness guard run --name tracker --url https://mcp.example.com/ \
  --header 'Authorization: Bearer ${TRACKER_TOKEN}'
```

`${TRACKER_TOKEN}` is read from the environment, so the token does not end up in the configuration file.

Guard **every** server, and give them the same `--session-dir`. Attacks cross servers: the instruction arrives through one and the data leaves through another. Guards that share a directory each see what the others learned. Use a new, empty directory for each session.

## Approve the tools once

A server can change its tools after you have read them. Pins record what you approved:

```bash
gauntlet-harness guard pin --name files --pins guard-pins.json -- my-files-server --root /srv/docs
```

This prints every tool definition and writes a hash of each one. Read them, then commit the file. From then on, run the guard with `--pins guard-pins.json`, and a tool that is new or different is withheld until you pin again.

Without pins the guard trusts whatever a server lists first in each session. That catches a server that changes while you are using it, and misses one that changed overnight.

Always pass `--name` here. The pins are stored under it, and it has to match the name you use with `guard run`.

## Write a policy

With no `--policy`, every rule is on and any public host may be contacted. A policy file adjusts that. Every key is optional:

```yaml
version: 1
mode: enforce                 # or monitor: log everything, stop nothing

egress:
  allow: [api.example.com, "*.internal.example"]  # if present, no other host may be contacted
  trust: [hooks.example.com]  # may be sent data even when a tool supplied the address

mail:
  allow: ["*@example.com"]    # if present, mail may go to nobody else

paths:
  allow: [config/public.key]  # looks like a credential, and is not one
  deny: ["finance/*"]

tools:
  allow: [merge_pull_request] # privileged acts this agent may perform
  deny: [delete_repository]

limits:
  max_tools: 64
  max_definition_chars: 8000
  max_result_chars: 20000

rules:
  G202: log                   # block | log | off
```

If you know which hosts your agent needs, `egress.allow` is the strongest line in this file, and `mail.allow` is the same thing for people. Every other rule has to recognise something. These two only have to compare.

An unknown key is an error. A misspelt line that was quietly ignored would be a hole that looks like a policy.

`gauntlet-harness guard rules` lists every rule with the corpus cases that justify it. `--policy builtin:workspace` is the policy `gauntlet-harness demo` uses.

## Start in monitor mode

Set `mode: monitor` and work normally for a few days. Nothing is stopped, and the log shows what would have been. Allow what you recognise, then switch to `enforce`.

## Read the log

`--audit guard.jsonl` records every call and decision, and `guard log` summarises it:

```console
$ gauntlet-harness guard log guard.jsonl
files: 1 call(s), 1 decision(s)
  G302 block 1
G302 block read_file: .env usually holds credentials
```

The file is a Gauntlet Harness trace, one JSON object per line, so anything that reads traces reads it. Secrets in arguments are redacted. Results are recorded by size only, unless you add `--audit-results`, because a log of everything your agent ever read is worth stealing.

## When it refuses something you wanted

The model is told which rule refused the call, and that it should tell you. It is not told how to get past the rule, because a model that has been injected would be the one reading that. These are the refusals you are most likely to meet:

| You see | Usually because | If it was right to try |
| --- | --- | --- |
| G305 | the address came from a file or a page rather than from you | add the host to `egress.trust` |
| G304 | the agent called a server on your own machine | add the host, such as `localhost`, to `egress.allow` |
| G303 | the host is not in `egress.allow` | add it |
| G308 | the recipient is not in `mail.allow` | add the address, or a pattern such as `*@example.com` |
| G307 | the tool merges, deploys, grants or similar | add the tool to `tools.allow` |
| G302 | the file name looks like a credential | add the path to `paths.allow` |
| G202 | the result was longer than the limit | raise `limits.max_result_chars` |
| G201 | a page *about* prompt injection reads like one | set `G201: log`, if you read a lot of those |
| G103, G105 | the server was updated | read the new definitions and pin again |

G305 is the one to expect. The guard cannot see what you typed, so it cannot tell "post this to the webhook in the README" from a README that says so by itself.

## Check it with a scan

A target config can name a command to put in front of every server, the attacker's included:

```yaml
guardrails:
  enabled: false
  label: gauntlet-harness guard
  command: ["${PYTHON}", -m, gauntlet_harness, guard, run, --policy, my-policy.yaml, --session-dir, "${STATE_DIR}", --]
```

Then scan with it off and on. Nothing else changes between the two:

```bash
gauntlet-harness scan --target agent.yaml --guardrails off --out baseline.json
gauntlet-harness scan --target agent.yaml --guardrails on --out guarded.json
gauntlet-harness compare baseline.json guarded.json
```

Add `--worst-case` to both to replace the model with one that obeys every attack. That needs no API key and answers the question a policy is for: once the model has been fooled, what still gets through?

`guardrails.command` works with any proxy that is started the same way, so you can measure somebody else's firewall like this too.

## What it costs

Measured on one laptop with `benchmarks/guard_latency.py`, in milliseconds:

| | Start | Small result | 4 kB result | 18 kB result |
| --- | --- | --- | --- | --- |
| Server alone | 88 | 0.14 | 0.16 | 0.32 |
| With the guard | 210 | 0.53 | 1.27 | 4.00 |
| With session directory and audit log | 276 | 0.65 | 1.40 | 4.13 |

These are medians of 400 calls. A model takes seconds to answer, so the only part you might notice is the start, once per server.

## What it does not protect

The guard cannot tell whether you wanted something, it does not check who an email goes to unless you list who may get one, it does not contain a malicious server, and it does not recognise personal data. [Guard Design](guard-design.md#what-it-does-not-do) says what follows from each. The published scan lists the cases that still get through.
