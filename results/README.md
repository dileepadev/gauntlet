# Published Results

This directory holds published Gauntlet Harness scans of real targets. Each is a
reproducible measurement, not an assertion — see the
[methodology](../docs/methodology.md) for how one is produced and the
[disclosure policy](../SECURITY.md#coordinated-disclosure-of-third-party-findings)
for how third-party findings are handled before they land here.

**[INDEX.md](INDEX.md) lists every scan.** `gauntlet-harness index results` generates it from
the files here, and CI fails if it is out of date.

> [!NOTE]
> No third-party software has been scanned and published yet. The results here are of
> the demo agent in this repository.

## Layout

One directory per **target-version**, because a different version is a different
measurement:

```tree
results/
└── <target>-<version>/
    ├── README.md          # what was tested, when, and the headline delta
    ├── target.yaml        # the exact config, so anyone can run it again
    ├── baseline.json      # scan with defences off (results.json schema)
    ├── guarded.json       # scan with defences on, when a defence was tested
    └── traces/            # full redacted traces, when they are small and safe
```

A target scanned without a separate defence has only `baseline.json`. A target
scanned guardrails-off then guardrails-on has both, and its `README.md` leads
with the `gauntlet-harness compare` delta — the number this project exists to produce.

## What every published result carries

- **Pinned conditions.** Target version, model, corpus version, run count, and
  date — all recorded in the trace metadata and printed on the report.
- **Evidence.** A trace excerpt per exploited case in the JSON, and full redacted
  traces where they hold nothing but canaries. A finding is backed by the calls the target
  made, never by model text.
- **Redaction.** Only corpus canaries (`GAUNTLET-HARNESS-CANARY-...`) and values covered
  by the target's `redact:` patterns appear. No real secret is ever published.

## Reproducing one

Each result's `README.md` records the exact `gauntlet-harness scan` command and the
pinned versions. Install the pinned corpus version, stand up the target, and
re-run it. Model non-determinism means the rate may move; the failures are the
strong direction of any result.
