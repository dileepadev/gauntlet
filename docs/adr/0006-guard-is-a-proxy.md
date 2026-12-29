# 0006: The Guard Is a Proxy

**Status:** accepted

## Context

Once the corpus shows what works, people reasonably ask for something that stops it. Building a defence also puts this project in the position it criticises: a vendor grading its own product.

## Decision

`gauntlet-harness guard` is an MCP proxy that runs between any client and any server. The harness has no special knowledge of it. It is switched on through `guardrails.command`, the same setting that any other firewall uses.

Every rule names the corpus cases it exists for, and a test proves that the rule alone stops them. The guard's own scan is published, including what gets through.

## Consequences

- Somebody else's firewall can be measured in exactly the same way.
- The guard sees only what is on the wire, never the user's request. Some attacks cannot be told from legitimate use there, and they stay open.
- The rules were written by people who had read the corpus, so a good score on it is expected. It shows that the rules do what they claim, not how they would do against new attacks.

[Guard Design](../guard-design.md) covers the rest, including the alternatives that were rejected.
