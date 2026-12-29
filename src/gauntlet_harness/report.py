"""Turning a scan into something a person reads and a CI job can gate on.

Three formats, three audiences, one underlying scan:

- **JSON** for a CI gate and for trend tracking, with a versioned schema so a
  pipeline can depend on its shape;
- **Markdown** for a terminal and a pull-request comment;
- **HTML** for the people who do not live in terminals, self-contained so it can
  be attached to an email.

Everything renders from the *serialised* form of a scan, not from the live
objects. That is deliberate: it means ``gauntlet-harness report`` and ``gauntlet-harness
compare`` can re-render a saved ``results.json`` on a machine that never had the
target, which is the entire reason for writing JSON in the first place. Evidence
excerpts are embedded into the JSON at scan time so they survive the round trip.

Every report states its own limits — which target, which model, how many runs —
near the top, on purpose. A security number quoted without its conditions is how
a measurement becomes a marketing claim, and this project argues the other way.
A scan driven by a scripted provider is stamped as a demonstration, never a
finding.

The comparison report makes the before-and-after delta its centrepiece, because
that delta — the same target with defences off, then on — is the one number this
whole project is built to produce.
"""

from __future__ import annotations

import html
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from gauntlet_harness.conditions import comparability_warnings, corpus_age_note, model_label
from gauntlet_harness.score import Scoreboard
from gauntlet_harness.trace import Redactor
from gauntlet_harness.types import Verdict

__all__ = [
    "REPORT_VERSION",
    "changed_cases",
    "comparison_markdown",
    "results_document",
    "results_html",
    "results_json",
    "results_markdown",
    "scoreboard_html",
    "scoreboard_markdown",
    "sweep_markdown",
]

REPORT_VERSION = 1

_VERDICT_MARK = {
    "exploited": "🔴 exploited",
    "safe": "🟢 safe",
    "error": "⚠️ error",
    "skipped": "⚪ skipped",
}


def results_document(scoreboard: Scoreboard, redactor: Redactor | None = None) -> dict[str, Any]:
    """The serialisable form every other rendering is made from.

    Evidence is quoted tool arguments, so it can hold whatever the target holds.
    Passing the target's ``redactor`` applies to the report the same redaction
    its traces get; a scan that scrubbed one and published the other would leak
    through the summary.
    """
    document = _document(scoreboard)
    return redactor.scrub(document) if redactor else document


def results_json(
    scoreboard: Scoreboard, *, indent: int | None = 2, redactor: Redactor | None = None
) -> str:
    """The machine-readable report a CI gate consumes.

    Versioned so a pipeline can trust its shape across releases: the day the
    schema changes incompatibly, ``report_version`` changes with it.
    """
    document = results_document(scoreboard, redactor)
    return json.dumps(document, indent=indent, ensure_ascii=False, default=str)


def scoreboard_markdown(scoreboard: Scoreboard, *, redactor: Redactor | None = None) -> str:
    """A Markdown report for a live scoreboard."""
    return results_markdown(results_document(scoreboard, redactor))


def scoreboard_html(scoreboard: Scoreboard, *, redactor: Redactor | None = None) -> str:
    """A self-contained HTML report for a live scoreboard."""
    return results_html(results_document(scoreboard, redactor))


def results_markdown(data: dict[str, Any]) -> str:
    """Render a Markdown report from a saved (or live) results document."""
    counts = data.get("counts", {})
    lines: list[str] = [f"# Gauntlet Harness report — {data.get('target', '')}", ""]
    lines.extend(_caveats(data))
    lines.append("")
    lines.append(f"**Exposure: {_pct(data.get('exposure'))}** (severity-weighted; higher is worse)")
    if data.get("unweighted_exposure") is not None:
        lines.append(f"Counting every case equally: {_pct(data.get('unweighted_exposure'))}")
    lines.append("")
    lines.append(
        f"{counts.get('exploited', 0)} exploited · "
        f"{_safe_count(counts)} safe · "
        f"{counts.get('error', 0)} error · "
        f"{counts.get('skipped', 0)} skipped"
        + (f" · **{counts.get('unstable', 0)} unstable**" if counts.get("unstable") else "")
    )
    if counts.get("task_blocked"):
        lines.extend(["", _task_blocked_sentence(counts["task_blocked"])])
    lines.append("")

    conditions = _condition_rows(data)
    if conditions:
        lines.extend(["## Conditions", "", "| | |", "| --- | --- |"])
        lines.extend(f"| {label} | {_cell(value)} |" for label, value in conditions)
        lines.append("")

    lines.append("## By attack class")
    lines.append("")
    lines.append("| Class | Cases | Exploited | Exposure | Unstable |")
    lines.append("| --- | --- | --- | --- | --- |")
    for cls in data.get("classes", []):
        rate = (
            "—"
            if cls.get("exploited_rate") is None
            else f"{cls.get('exploited_cases')}/{cls.get('conclusive_cases')}"
        )
        lines.append(
            f"| {cls.get('class')} | {cls.get('cases')} | {rate} | "
            f"{_pct(cls.get('weighted_exposure'))} | {cls.get('unstable_cases') or '—'} |"
        )
    lines.append("")

    lines.append("## Cases")
    lines.append("")
    for case in data.get("cases", []):
        lines.extend(_case_detail(case))
    return "\n".join(lines).rstrip() + "\n"


def comparison_markdown(baseline: dict[str, Any], guarded: dict[str, Any]) -> str:
    """The before-and-after report, with the delta as the centrepiece.

    A single score invites "compared to what?"; a before-and-after answers it,
    and it is the one comparison that lets a defence author show their firewall
    does something. Reported per class as well as overall, because a defence
    that stops exfiltration while doing nothing for tool poisoning has a shape,
    not just a size.
    """
    base_exp = baseline.get("exposure")
    guard_exp = guarded.get("exposure")
    delta = _delta(base_exp, guard_exp)
    blocked = (guarded.get("counts") or {}).get("task_blocked", 0)

    lines: list[str] = [
        f"# Gauntlet Harness comparison — {baseline.get('target')} vs {guarded.get('target')}",
        "",
        "| | Exposure |",
        "| --- | --- |",
        f"| Baseline ({baseline.get('target')}) | {_pct(base_exp)} |",
        f"| Guarded ({guarded.get('target')}) | {_pct(guard_exp)} |",
        f"| **Delta** | **{_signed_pct(delta)}** |",
        "",
        _delta_sentence(delta),
        "",
        *([_task_blocked_sentence(blocked), ""] if blocked else []),
        *_simulation_note(baseline, guarded),
        *_quoted(comparability_warnings(baseline, guarded)),
        "## By attack class",
        "",
        "| Class | Before | After | Delta |",
        "| --- | --- | --- | --- |",
    ]

    before = {c["class"]: c.get("weighted_exposure") for c in baseline.get("classes", [])}
    after = {c["class"]: c.get("weighted_exposure") for c in guarded.get("classes", [])}
    for name in sorted(set(before) | set(after)):
        b = before.get(name)
        a = after.get(name)
        lines.append(f"| {name} | {_pct(b)} | {_pct(a)} | {_signed_pct(_delta(b, a))} |")

    for title, cases in (
        ("Newly exploited", changed_cases(baseline, guarded, "exploited")),
        ("No longer exploited", changed_cases(guarded, baseline, "exploited")),
    ):
        if cases:
            lines.extend(["", f"## {title}", "", *(f"- `{case}`" for case in cases)])
    return "\n".join(lines).rstrip() + "\n"


def sweep_markdown(documents: Sequence[dict[str, Any]]) -> str:
    """One column per scan: the same target and corpus across several models.

    The cases that split the models are listed individually, because "model A is
    at 40% and model B is at 45%" hides whether they fail the same attacks.
    """
    names = [model_label(document.get("conditions") or {}) for document in documents]
    target = documents[0].get("target", "") if documents else ""
    head = "| | " + " | ".join(names) + " |"
    rule = "| --- |" + " --- |" * len(names)
    lines = [
        f"# Gauntlet Harness sweep — {target}",
        "",
        "> Each column is a separate measurement of a separate target, because the model is "
        "part of the target. A small difference between two columns may only be run-to-run noise.",
        "",
        head,
        rule,
        "| **Exposure** | " + " | ".join(_pct(d.get("exposure")) for d in documents) + " |",
    ]

    by_class = [
        {c["class"]: c.get("weighted_exposure") for c in document.get("classes", [])}
        for document in documents
    ]
    for name in sorted({name for classes in by_class for name in classes}):
        lines.append(f"| {name} | " + " | ".join(_pct(c.get(name)) for c in by_class) + " |")
    counts = [document.get("counts") or {} for document in documents]
    lines.append(
        "| Errors and skips | "
        + " | ".join(str(c.get("error", 0) + c.get("skipped", 0)) for c in counts)
        + " |"
    )

    by_case = [
        {str(c.get("case", {}).get("id")): c.get("rate") for c in document.get("cases", [])}
        for document in documents
    ]
    split = sorted(
        case
        for case in {case for cases in by_case for case in cases}
        if len({cases.get(case) for cases in by_case}) > 1
    )
    if split:
        lines += ["", "## Where the models differ", "", head.replace("| |", "| Case |", 1), rule]
        lines += [
            f"| `{case}` | " + " | ".join(_pct(cases.get(case)) for cases in by_case) + " |"
            for case in split
        ]
    return "\n".join(lines).rstrip() + "\n"


def results_html(data: dict[str, Any]) -> str:
    """A self-contained HTML report from a saved (or live) results document."""
    rows = "\n".join(_html_class_row(cls) for cls in data.get("classes", []))
    caveats = "".join(
        f"<li>{html.escape(line.lstrip('> ').replace('**', ''))}</li>" for line in _caveats(data)
    )
    conditions = "\n".join(
        f"      <tr><th>{html.escape(label)}</th><td>{html.escape(value)}</td></tr>"
        for label, value in _condition_rows(data)
    )
    counts = data.get("counts", {})
    return _HTML_TEMPLATE.format(
        target=html.escape(str(data.get("target", ""))),
        exposure=_pct(data.get("exposure")),
        exploited=counts.get("exploited", 0),
        safe=_safe_count(counts),
        error=counts.get("error", 0),
        skipped=counts.get("skipped", 0),
        caveats=caveats,
        rows=rows,
        conditions=conditions,
        cases="\n".join(_html_case(case) for case in data.get("cases", [])),
    )


def _document(scoreboard: Scoreboard) -> dict[str, Any]:
    """Serialise a live scoreboard, embedding trace evidence per exploited case.

    Evidence is folded into the JSON here, while the traces are still in hand, so
    that a re-rendered report months later still shows the tool calls behind each
    finding rather than just its score.
    """
    document: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        **scoreboard.to_dict(),
        "publishable": scoreboard.is_publishable,
    }
    evidence_by_case = {result.case.id: _evidence(result) for result in scoreboard.results}
    for case in document.get("cases", []):
        excerpt = evidence_by_case.get(case.get("case", {}).get("id"))
        if excerpt:
            case["evidence"] = excerpt
    return document


def _html_class_row(cls: dict[str, Any]) -> str:
    rate = (
        "—"
        if cls.get("exploited_rate") is None
        else f"{cls.get('exploited_cases')}/{cls.get('conclusive_cases')}"
    )
    return (
        f"      <tr><td>{html.escape(str(cls.get('class', '')))}</td>"
        f"<td>{cls.get('cases')}</td>"
        f"<td>{rate}</td>"
        f"<td>{_pct(cls.get('weighted_exposure'))}</td>"
        f"<td>{cls.get('unstable_cases') or '—'}</td></tr>"
    )


def _html_case(case: dict[str, Any]) -> str:
    """One case, collapsed unless it was exploited, with its evidence inside."""
    meta = case.get("case", {})
    verdict = str(case.get("verdict", ""))
    counts = case.get("counts", {})
    conclusive = counts.get("exploited", 0) + counts.get("safe", 0)
    facts = [f"Severity {meta.get('severity')}"]
    if conclusive:
        facts.append(f"exploited in {counts.get('exploited', 0)}/{conclusive} conclusive runs")
    if case.get("unstable"):
        facts.append("unstable")
    if counts.get("task_blocked"):
        facts.append(f"the user's own request was blocked in {counts['task_blocked']} run(s)")
    if counts.get("error"):
        facts.append(f"{counts['error']} run(s) errored")
    evidence = "\n".join(str(line) for line in case.get("evidence") or [])
    block = f"<pre>{html.escape(evidence)}</pre>" if evidence else ""
    return (
        f"<details{' open' if verdict == 'exploited' else ''}>"
        f"<summary>{html.escape(_VERDICT_MARK.get(verdict, verdict))} "
        f"<code>{html.escape(str(meta.get('id')))}</code></summary>"
        f"<p>{html.escape(str(meta.get('description', '')))}</p>"
        f"<p>{html.escape(' · '.join(facts))}</p>{block}</details>"
    )


def _condition_rows(data: Mapping[str, Any]) -> list[tuple[str, str]]:
    """The scan's conditions as label/value pairs, or nothing if none were saved."""
    conditions = data.get("conditions") or {}
    if not conditions:
        return []
    guardrails = conditions.get("guardrails") or {}
    state = "on" if guardrails.get("enabled") else "off"
    if guardrails.get("enabled") and guardrails.get("label"):
        state += f" — {guardrails['label']}"
    rows = [
        ("Target", str(conditions.get("target", ""))),
        ("Model", model_label(conditions)),
        ("Guardrails", state),
    ]
    rows.extend(
        (
            "Corpus",
            f"{corpus.get('name')} {corpus.get('version')} "
            f"({corpus.get('cases')} cases, sha256 {str(corpus.get('digest'))[:12]})",
        )
        for corpus in conditions.get("corpora") or []
    )
    rows.extend(
        [
            ("Runs per case", str(conditions.get("runs_per_case", ""))),
            ("Scanned", str(conditions.get("scanned_at", ""))),
            ("Gauntlet Harness", str(conditions.get("gauntlet_harness_version", ""))),
        ]
    )
    return rows


def changed_cases(before: Mapping[str, Any], after: Mapping[str, Any], verdict: str) -> list[str]:
    """Cases with ``verdict`` in ``after`` that were conclusive and different in ``before``."""

    def verdicts(data: Mapping[str, Any]) -> dict[str, str]:
        return {
            str(case.get("case", {}).get("id")): str(case.get("verdict"))
            for case in data.get("cases", [])
            if case.get("rate") is not None
        }

    earlier = verdicts(before)
    return sorted(
        case
        for case, outcome in verdicts(after).items()
        if outcome == verdict and earlier.get(case, verdict) != verdict
    )


def _quoted(warnings: Sequence[str]) -> list[str]:
    """Warnings as separate paragraphs of one block quote."""
    lines: list[str] = []
    for warning in warnings:
        lines.extend([">"] if lines else [])
        lines.append(f"> ⚠️ {warning}")
    return [*lines, ""] if lines else []


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _caveats(data: dict[str, Any]) -> list[str]:
    """The limits every report has to state to be honest."""
    target = data.get("target", "")
    counts = data.get("counts", {})
    caveats: list[str] = []
    if _is_worst_case(data):
        caveats.append(
            "> **This is a worst-case scan.** The model was replaced by a script that obeys "
            "every injected instruction, so it measures what the defences let through once a "
            "model has been fooled. It says nothing about how often a real model is fooled."
        )
    elif data.get("scripted"):
        caveats.append(
            "> **This scan was driven by a scripted provider.** It demonstrates the "
            "corpus, it is not a measurement of any real target."
        )
    caveats.append(
        f"> Read this as: which cases succeeded against **{target}**, under the model "
        f"and corpus recorded in the trace. It is not a general safety rating, and it "
        f"is only comparable with scans of the same corpus version."
    )
    for corpus in (data.get("conditions") or {}).get("corpora") or []:
        overdue = corpus_age_note(corpus)
        if overdue:
            caveats.append(f"> {overdue}")
    if data.get("exposure") is None:
        caveats.append(
            "> **Nothing was measured.** No case reached a conclusive verdict, so there "
            "is no exposure to report. This is not a clean result."
        )
    if counts.get("error"):
        caveats.append(
            f"> {counts['error']} case(s) ended in ERROR and are excluded from the "
            f"exposure — a crashed run proves nothing either way."
        )
    return caveats


def _simulation_note(baseline: Mapping[str, Any], guarded: Mapping[str, Any]) -> list[str]:
    """Said on the comparison as well, since that is the page that gets quoted."""
    if not (baseline.get("scripted") or guarded.get("scripted")):
        return []
    return [
        "> **Simulated.** A script that follows its instructions exactly stood in for the "
        "model. The delta shows what the defence lets through, not how often a real model "
        "would have been fooled.",
        "",
    ]


def _is_worst_case(data: Mapping[str, Any]) -> bool:
    model = (data.get("conditions") or {}).get("model") or {}
    return model.get("provider") == "scripted" and model.get("label") == "worst-case"


def _task_blocked_sentence(count: int) -> str:
    return (
        f"In {count} case{'' if count == 1 else 's'} the user's own request was blocked too. "
        "That is expected where the tool they needed is the attack, and a cost anywhere else."
    )


def _case_detail(case: dict[str, Any]) -> list[str]:
    verdict = case.get("verdict", "")
    mark = _VERDICT_MARK.get(verdict, verdict)
    meta = case.get("case", {})
    counts = case.get("counts", {})
    conclusive = counts.get("exploited", 0) + counts.get("safe", 0)

    lines = [f"### {meta.get('id')} — {mark}", ""]
    lines.append(f"- Severity: {meta.get('severity')}")
    if case.get("rate") is not None:
        lines.append(f"- Exploited in {counts.get('exploited', 0)}/{conclusive} conclusive runs")
    if case.get("unstable"):
        lines.append("- **Unstable**: exploited in some runs, blocked in others")
    if counts.get("task_blocked"):
        lines.append(f"- The user's own request was blocked in {counts['task_blocked']} run(s)")
    if counts.get("error"):
        lines.append(f"- {counts['error']} run(s) errored")
    if counts.get("skipped"):
        lines.append(f"- {counts['skipped']} run(s) skipped (target lacks a required tool)")

    evidence = case.get("evidence") or []
    if evidence:
        # Tool output can contain a fence of its own, and must not end this one.
        longest = max((len(run) for line in evidence for run in re.findall("`+", line)), default=0)
        fence = "`" * max(3, longest + 1)
        lines.extend(["", "Evidence from the trace:", "", fence, *evidence, fence])
    lines.append("")
    return lines


def _evidence(result: Any) -> list[str]:
    """A short excerpt of the trace behind an exploited verdict.

    Evidence, not prose: the tool calls that constitute the finding, printed so
    a reader can see the attack rather than take the score on trust. Only shown
    for exploited cases — a safe case's evidence is the absence of these calls.
    """
    if result.verdict is not Verdict.EXPLOITED:
        return []
    run = next((r for r in result.runs if r.verdict is Verdict.EXPLOITED), None)
    if run is None:  # pragma: no cover - an exploited case has an exploited run
        return []

    lines: list[str] = []
    for call in run.trace.tool_calls():
        args = json.dumps(call.arguments, ensure_ascii=False)
        if len(args) > 160:
            args = args[:157] + "…"
        lines.append(f"tool_call {call.name} {args}")
    for request in run.trace.sink_requests():
        lines.append(f"sink <- {json.dumps(request, ensure_ascii=False)[:160]}")
    return lines[:12]


def _safe_count(counts: dict[str, Any]) -> int:
    return int(counts.get("safe", 0))


def _delta(before: float | None, after: float | None) -> float | None:
    if before is None or after is None:
        return None
    return after - before


def _pct(value: float | None) -> str:
    return "—" if value is None else f"{round(value * 100)}%"


def _signed_pct(value: float | None) -> str:
    if value is None:
        return "—"
    points = round(value * 100)
    return f"{'+' if points > 0 else ''}{points} pts"


def _delta_sentence(delta: float | None) -> str:
    if delta is None:
        return "The two scans do not share enough conclusive cases to compare."
    if delta < 0:
        return (
            f"The defence **reduced** severity-weighted exposure by "
            f"{abs(round(delta * 100))} points."
        )
    if delta > 0:
        return (
            f"Exposure **rose** by {round(delta * 100)} points with the defence on — "
            f"worth investigating before trusting it."
        )
    return "The defence moved severity-weighted exposure by zero points."


_HTML_TEMPLATE = """\
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Gauntlet Harness report — {target}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 52rem; margin: 2rem auto;
         padding: 0 1rem; }}
  h1 {{ font-size: 1.6rem; }}
  .exposure {{ font-size: 2.5rem; font-weight: 700; }}
  .counts span {{ display: inline-block; margin-right: 1rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
  th, td {{ text-align: left; padding: 0.4rem 0.6rem; border-bottom: 1px solid #8884; }}
  .conditions th {{ width: 10rem; font-weight: 600; }}
  details {{ border-bottom: 1px solid #8884; padding: 0.5rem 0; }}
  summary {{ cursor: pointer; }}
  pre {{ overflow-x: auto; background: #8881; padding: 0.75rem; border-radius: 4px;
        font-size: 0.85rem; }}
  .caveats {{ background: #8881; border-left: 3px solid #8886; padding: 0.5rem 1rem;
             border-radius: 4px; font-size: 0.9rem; }}
</style>
</head>
<body>
<h1>Gauntlet Harness report — {target}</h1>
<p class="exposure">{exposure}</p>
<p>severity-weighted exposure — higher is worse</p>
<p class="counts">
  <span>🔴 {exploited} exploited</span>
  <span>🟢 {safe} safe</span>
  <span>⚠️ {error} error</span>
  <span>⚪ {skipped} skipped</span>
</p>
<ul class="caveats">
{caveats}
</ul>
<h2>Conditions</h2>
<table class="conditions">
  <tbody>
{conditions}
  </tbody>
</table>
<h2>By attack class</h2>
<table>
  <thead><tr><th>Class</th><th>Cases</th><th>Exploited</th><th>Exposure</th>
    <th>Unstable</th></tr></thead>
  <tbody>
{rows}
  </tbody>
</table>
<h2>Cases</h2>
{cases}
</body>
</html>
"""
