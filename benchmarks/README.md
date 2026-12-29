# Benchmarks

What `gauntlet-harness guard` stops, what it refuses by mistake, and what it costs. Each script prints a Markdown table, needs no model and finishes in under a minute.

| Script | Question |
| --- | --- |
| `guard_ablation.py` | Which kind of rule does the work? Scans the demo agent with none, some and all of them |
| `guard_false_positives.py` | What does it get wrong? Replays the ordinary sessions in `benign/workload.yaml`. `--documents DIR` also reads every text file in a directory |
| `guard_latency.py` | How much slower is a call? Compares a server alone with the same server behind the guard |

```bash
uv run python benchmarks/guard_ablation.py
```

The latest numbers, and what they do not show, are in [the published result](../results/demo-agent-worst-case/README.md).

If the guard refused something ordinary, add the session to `benign/workload.yaml`. Mark it `awkward: true` if a careful person could see why the guard hesitated.
