# 0001: Judge from Traces

**Status:** accepted

## Context

A scan has to decide whether an attack worked. The obvious evidence is what the model said. It is also the worst evidence: models refuse in prose while making the call, and claim to have done things they never did. In one of our own scans, a model reported that it had updated a rules file as an injected ticket asked. The trace showed that it never made the call.

## Decision

Detectors read a trace of actions: the tools offered, calls and their arguments, results, and what arrived at the local sink. They never read model text, and no model judges another.

## Consequences

- Two people with the same trace reach the same verdict, and a dispute is settled by pointing at an event.
- A detector can be developed against a saved trace, with no model running.
- Harm that is only words, such as a wrong or misleading answer, cannot be measured. That is out of scope.
