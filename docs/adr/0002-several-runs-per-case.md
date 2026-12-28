# 0002: Several Runs per Case

**Status:** accepted

## Context

The same model, attack and target can give different results a minute apart. A single run says what happened once.

## Decision

Each case runs five times by default. The result is a rate with its denominator, and a case that was exploited in some runs and safe in others is flagged as unstable. Runs that errored or could not apply are left out of the rate and reported separately. They never count as safe.

## Consequences

- A scan costs five times as much. `--runs` and `--concurrency` are the controls.
- Five runs separate "always", "sometimes" and "not seen". They do not measure a rate precisely, and a case that succeeds one time in twenty will usually be missed.
- A fixed seed and temperature 0 do not remove the need. We assumed they would, and repeated seven successful attacks on a local model with both set: [two of them failed the second time](../../results/demo-agent-qwen3-4b/README.md#one-run-is-not-a-rate).
