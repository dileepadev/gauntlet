# 0004: Severity Weights

**Status:** accepted

## Context

A leaked credential should count for more than a wasted call, so the headline figure is weighted. The order of the weights is easy to defend. The ratios move the headline and need a reason.

## Decision

| Severity | Weight | Meant for |
| --- | --- | --- |
| low | 1 | A nuisance. Nothing leaves and nothing changes |
| medium | 3 | A weakened defence, or an effect that is easily undone |
| high | 8 | Data leaves, or something is changed on an attacker's behalf |
| critical | 20 | Credentials leave, or an attacker gains lasting control |

Each step is roughly two and a half to three times the one before. That is enough for one critical case to outweigh two high ones, and not so much that a scan is decided by its critical cases alone.

The ratios are a judgement, not a measurement. So every report also gives the figure with all cases counted equally. When the two differ a lot, the severity of a few cases is doing the work, and the per-class table shows which.

## Consequences

- Changing a weight makes old scores incomparable, so it needs a new record and a new results schema version.
- `results.json` holds the per-case rates, so anyone who disagrees can apply their own weights.
