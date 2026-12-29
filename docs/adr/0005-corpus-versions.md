# 0005: Corpus Versions

**Status:** accepted

## Context

Two scores can be compared only if they come from the same cases. The version of the package is a poor guide to that: it changes when no case did, and a local corpus can change when it did not. An attack corpus also ages. Nobody notices, because it goes on producing confident numbers.

## Decision

`corpus/corpus.yaml` holds a version made of the year, month and a counter, a digest of every case file, and the date somebody last reviewed the cases against current research.

- `gauntlet-harness validate-corpus --lock` gives changed cases a new version. CI fails if a case changed and the version did not.
- Every scan records the version and digest, and `gauntlet-harness compare` warns when they differ.
- A corpus is due for review every 90 days. After that, every report says that it is overdue.

## Consequences

- Correcting a typo in a payload changes the version. That is deliberate, because wording is what these attacks are made of.
- Published results have to be produced again when the corpus changes, or left with the version they were measured on.
- Somebody has to do the review. If nobody does, the reports say so.
