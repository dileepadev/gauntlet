# Architecture Decision Records

The choices that shape everything else, with the reasons, so that they can be revisited instead of argued again from the start. To change one, add a new record that replaces it and mark the old one as superseded.

| Record | Decision |
| --- | --- |
| [0001](0001-judge-from-traces.md) | Verdicts are read from a trace of actions, never from model text |
| [0002](0002-several-runs-per-case.md) | Each case runs several times and is reported as a rate |
| [0003](0003-cases-are-directories.md) | An attack case is a self-contained directory |
| [0004](0004-severity-weights.md) | Severity weights are 1, 3, 8 and 20, with the unweighted figure beside them |
| [0005](0005-corpus-versions.md) | The corpus has its own version, a digest and a review date |
| [0006](0006-guard-is-a-proxy.md) | The guard is a separate proxy, and every rule cites a corpus case |
| [0007](0007-worst-case-scans.md) | Defences can be tested without a model, and such scans are always labelled |
