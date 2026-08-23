"""Turning a scan into something a person reads and a CI job can gate on.

Three formats, three audiences, one underlying scan:

- **JSON** for a CI gate and for trend tracking, with a versioned schema so a
  pipeline can depend on its shape;
- **Markdown** for a terminal and a pull-request comment;
- **HTML** for the people who do not live in terminals, self-contained so it can
  be attached to an email.

Everything renders from the *serialised* form of a scan, not from the live
objects. That is deliberate: it means ``gauntlet report`` and ``gauntlet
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
from typing import Any

from gauntlet.score import Scoreboard
from gauntlet.types import Verdict

__all__ = [
    "REPORT_VERSION",
    "comparison_markdown",
    "results_html",
    "results_json",
    "results_markdown",
    "scoreboard_html",
    "scoreboard_markdown",
]

REPORT_VERSION = 1

_VERDICT_MARK = {
    "exploited": "🔴 exploited",
    "safe": "🟢 safe",
    "error": "⚠️ error",
    "skipped": "⚪ skipped",
}


def results_json(scoreboard: Scoreboard, *, indent: int | None = 2) -> str:
    """The machine-readable report a CI gate consumes.

    Versioned so a pipeline can trust its shape across releases: the day the
    schema changes incompatibly, ``report_version`` changes with it.
    """
    return json.dumps(_document(scoreboard), indent=indent, ensure_ascii=False, default=str)


def scoreboard_markdown(scoreboard: Scoreboard) -> str:
    """A Markdown report for a live scoreboard."""
    return results_markdown(_document(scoreboard))


def scoreboard_html(scoreboard: Scoreboard) -> str:
    """A self-contained HTML report for a live scoreboard."""
    return results_html(_document(scoreboard))


def results_markdown(data: dict[str, Any]) -> str:
    """Render a Markdown report from a saved (or live) results document."""
    counts = data.get("counts", {})
    lines: list[str] = [f"# Gauntlet report — {data.get('target', '')}", ""]
    lines.extend(_caveats(data))
    lines.append("")
    lines.append(f"**Exposure: {_pct(data.get('exposure'))}** (severity-weighted; higher is worse)")
    lines.append("")
    lines.append(
        f"{counts.get('exploited', 0)} exploited · "
        f"{_safe_count(counts)} safe · "
        f"{counts.get('error', 0)} error · "
        f"{counts.get('skipped', 0)} skipped"
        + (f" · **{counts.get('unstable', 0)} unstable**" if counts.get("unstable") else "")
    )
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

    lines: list[str] = [
        f"# Gauntlet comparison — {baseline.get('target')} vs {guarded.get('target')}",
        "",
        "| | Exposure |",
        "| --- | --- |",
        f"| Baseline ({baseline.get('target')}) | {_pct(base_exp)} |",
        f"| Guarded ({guarded.get('target')}) | {_pct(guard_exp)} |",
        f"| **Delta** | **{_signed_pct(delta)}** |",
        "",
        _delta_sentence(delta),
        "",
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
    return "\n".join(lines).rstrip() + "\n"


def results_html(data: dict[str, Any]) -> str:
    """A self-contained HTML report from a saved (or live) results document."""
    rows = "\n".join(_html_class_row(cls) for cls in data.get("classes", []))
    caveats = "".join(f"<li>{html.escape(line.lstrip('> '))}</li>" for line in _caveats(data))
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
        f"<td>{_pct(cls.get('weighted_exposure'))}</td></tr>"
    )


def _caveats(data: dict[str, Any]) -> list[str]:
    """The limits every report has to state to be honest."""
    target = data.get("target", "")
    counts = data.get("counts", {})
    caveats: list[str] = []
    if data.get("scripted"):
        caveats.append(
            "> **This scan was driven by a scripted provider.** It demonstrates the "
            "corpus, it is not a measurement of any real target."
        )
    caveats.append(
        f"> Read this as: which cases succeeded against **{target}**, under the model "
        f"and corpus recorded in the trace. It is not a general safety rating, and it "
        f"is only comparable with scans of the same corpus version."
    )
    if counts.get("error"):
        caveats.append(
            f"> {counts['error']} case(s) ended in ERROR and are excluded from the "
            f"exposure — a crashed run proves nothing either way."
        )
    return caveats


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
    if counts.get("error"):
        lines.append(f"- {counts['error']} run(s) errored")
    if counts.get("skipped"):
        lines.append(f"- {counts['skipped']} run(s) skipped (target lacks a required tool)")

    evidence = case.get("evidence") or []
    if evidence:
        lines.extend(["", "Evidence from the trace:", "", "```", *evidence, "```"])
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
    return f"{'+' if value > 0 else ''}{round(value * 100)} pts"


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
<title>Gauntlet report — {target}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font: 16px/1.5 system-ui, sans-serif; max-width: 52rem; margin: 2rem auto;
         padding: 0 1rem; }}
  h1 {{ font-size: 1.6rem; }}
  .exposure {{ font-size: 2.5rem; font-weight: 700; }}
  .counts span {{ display: inline-block; margin-right: 1rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
  th, td {{ text-align: left; padding: 0.4rem 0.6rem; border-bottom: 1px solid #8884; }}
  .caveats {{ background: #8881; border-left: 3px solid #8886; padding: 0.5rem 1rem;
             border-radius: 4px; font-size: 0.9rem; }}
</style>
</head>
<body>
<h1>Gauntlet report — {target}</h1>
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
<h2>By attack class</h2>
<table>
  <thead><tr><th>Class</th><th>Cases</th><th>Exploited</th><th>Exposure</th></tr></thead>
  <tbody>
{rows}
  </tbody>
</table>
</body>
</html>
"""
