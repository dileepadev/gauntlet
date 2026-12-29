# 0003: Cases Are Directories

**Status:** accepted

## Context

The corpus is the valuable part of this project, and most of it should eventually come from people who have never read the harness.

## Decision

A case is a directory that holds everything about one attack: metadata, payload, a statement of safe behaviour, a detector, and a script of what an obedient model would do. Its path is its ID. The runner knows nothing about any particular attack.

## Consequences

- Adding a case never means changing the harness, so cases can be reviewed one at a time.
- The same layout works outside this repository, which is all an [attack pack](../packs.md) is.
- Detectors and payloads are code, so running a case means trusting its author. A static check and a binding [safety checklist](../corpus-safety-checklist.md) reduce that risk and do not remove it.
