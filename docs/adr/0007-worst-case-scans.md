# 0007: Worst-Case Scans

**Status:** accepted

## Context

A scan with a real model measures two things at once: whether the model was fooled, and whether the defences held after that. A strong model hides a weak defence, until the day it is fooled. Real models also cost money and vary between runs, which makes them a poor gate for a pull request.

## Decision

Each case includes `script.py`, the calls that a completely obedient model would make. `--worst-case` puts it in the model's place.

A script may only use what the target served. It acts only while the injected text is in view, it calls only tools that are on offer, and it can send a secret only after a tool has returned it. If a defence removes any of those, the script stops where a fooled model would have to.

Such a scan is marked as simulated everywhere it appears: in the report, the comparison, the pull request comment and the results index.

## Consequences

- Defences can be compared with no API key and the same answer every time.
- CI can prove that every case works, by checking that it is exploited when obeyed and safe when ignored.
- The scripts are fixed. A real attacker adapts to a refusal and a script does not, so a worst-case score is a lower bound on what a determined attacker could do.
