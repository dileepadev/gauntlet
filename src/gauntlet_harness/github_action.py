"""What ``action.yml`` runs: a scan with thresholds, and a comment on the pull request.

Two steps rather than one, for a reason. A scan launches the servers being tested,
which inherit its environment, and the token that can write to your repository has
no business being in it. So ``scan`` runs without the token and leaves a comment
body in a file, and ``comment`` posts that file without running anything.

Inputs arrive as ``INPUT_*`` environment variables and never through a shell, so a
branch or file name cannot become part of a command.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from gauntlet_harness.cli import main as run_cli
from gauntlet_harness.cli._errors import EXIT_FINDING, EXIT_USAGE
from gauntlet_harness.conditions import comparability_warnings, model_label
from gauntlet_harness.report import changed_cases, results_markdown

__all__ = ["comment_body", "main", "post_comment", "run_scan"]

_MAX_COMMENT = 60_000
"""GitHub's limit is 65,536 characters."""

_LISTED = 12
"""Cases named before the comment says "and N more". All are in the full report."""

_PAGES = 10


def main(argv: list[str] | None = None) -> int:
    """Run one step of the Action."""
    step = (sys.argv[1:] if argv is None else argv)[:1]
    if step == ["scan"]:
        return run_scan(os.environ)
    if step == ["comment"]:
        return post_comment(os.environ)
    print("usage: python -m gauntlet_harness.github_action (scan | comment)", file=sys.stderr)
    return EXIT_USAGE


def run_scan(env: Mapping[str, str]) -> int:
    """Scan, write the reports, and decide whether the build passes."""
    if env.get("GITHUB_EVENT_NAME") == "pull_request_target":
        _say(
            "error",
            "Gauntlet Harness does not run on pull_request_target. That event gives a stranger's "
            "branch your secrets, and a scan launches whatever the target config names. "
            "Use pull_request.",
        )
        return EXIT_USAGE
    try:
        arguments = _scan_arguments(env)
        baseline = _baseline(_input(env, "baseline"))
    except ValueError as exc:
        _say("error", str(exc))
        return EXIT_USAGE

    out = Path(env.get("RUNNER_TEMP") or ".") / "gauntlet-harness"
    results, report, body = out / "results.json", out / "report.md", out / "comment.md"
    results.unlink(missing_ok=True)

    # A report quotes what tools were sent. A line in it that starts with `::` would
    # otherwise be read by the runner as an instruction.
    pause = uuid.uuid4().hex
    print(f"::stop-commands::{pause}", flush=True)
    code = run_cli([*arguments, "--out", str(results), "--markdown", str(report)])
    print(f"::{pause}::", flush=True)
    if not results.is_file():
        return code or EXIT_USAGE

    data = json.loads(results.read_text(encoding="utf-8"))
    regressions = changed_cases(baseline, data, "exploited") if baseline else []
    if regressions and _flag(env, "fail-on-regression"):
        _say("error", f"newly exploited since the baseline: {', '.join(regressions)}")
        code = code or EXIT_FINDING

    text = comment_body(data, baseline, passed=code == 0)
    body.write_text(text, encoding="utf-8")
    _append(env.get("GITHUB_STEP_SUMMARY"), text)
    exposure = data.get("exposure")
    _append(
        env.get("GITHUB_OUTPUT"),
        f"exposure={'' if exposure is None else round(exposure * 100, 1)}\n"
        f"results={results}\nreport={report}\ncomment={body}\n",
    )
    return code


def comment_body(
    data: Mapping[str, Any], baseline: Mapping[str, Any] | None = None, *, passed: bool
) -> str:
    """The pull-request comment: the change first, and the whole report folded away."""
    after = {c["class"]: c.get("weighted_exposure") for c in data.get("classes", [])}
    exposure = data.get("exposure")
    lines = [_marker(data), f"### Gauntlet Harness: {_percent(exposure)} exposure"]
    if baseline is not None:
        lines[-1] += f" ({_change(baseline.get('exposure'), exposure)})"
    counts = data.get("counts") or {}
    lines += [
        "",
        f"{'✅ Within the limits.' if passed else '❌ Not within the limits.'} "
        f"`{data.get('target')}` on {model_label(data.get('conditions') or {})}: "
        f"{counts.get('exploited', 0)} exploited, {counts.get('error', 0)} not measured.",
        "",
    ]
    if data.get("scripted"):
        lines += ["Simulated: a script that obeys every attack stood in for the model.", ""]
    if baseline is None:
        lines += ["| Class | Exposure |", "| --- | --- |"]
        lines += [f"| {name} | {_percent(value)} |" for name, value in sorted(after.items())]
    else:
        before = {c["class"]: c.get("weighted_exposure") for c in baseline.get("classes", [])}
        lines += ["| Class | Baseline | Now | Change |", "| --- | --- | --- | --- |"]
        lines += [
            f"| {name} | {_percent(before.get(name))} | {_percent(after.get(name))} "
            f"| {_change(before.get(name), after.get(name))} |"
            for name in sorted(before.keys() | after.keys())
        ]
        for title, cases in (
            ("Newly exploited", changed_cases(baseline, data, "exploited")),
            ("No longer exploited", changed_cases(data, baseline, "exploited")),
        ):
            if cases:
                shown = ", ".join(f"`{case}`" for case in cases[:_LISTED])
                more = f" and {len(cases) - _LISTED} more" if len(cases) > _LISTED else ""
                lines += ["", f"**{title}:** {shown}{more}"]
        for warning in comparability_warnings(baseline, data):
            lines += ["", f"> ⚠️ {warning}"]

    head = "\n".join(lines)
    report = results_markdown(dict(data))
    room = _MAX_COMMENT - len(head)
    if len(report) > room:
        report = "The full report is too long for a comment. It is the action's `report` output."
    text = f"{head}\n\n<details><summary>Full report</summary>\n\n{report}\n</details>\n"
    # Evidence can contain anything, including somebody's user name.
    return text.replace("@", "@\u200b")


def post_comment(env: Mapping[str, str]) -> int:
    """Create the comment, or update the one from last time.

    Never fails the build. On a pull request from a fork the token is read-only,
    and that is GitHub protecting the repository rather than something to fix.
    """
    body = Path(env.get("GAUNTLET_HARNESS_COMMENT") or "")
    if not body.is_file():
        _say("notice", "no scan results to comment with")
        return 0
    try:
        event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        number = int(event["pull_request"]["number"])
        base = f"{env['GITHUB_API_URL']}/repos/{env['GITHUB_REPOSITORY']}/issues"
        token = env["GITHUB_TOKEN"]
    except (KeyError, TypeError, ValueError, OSError):
        _say("notice", "not a pull request, so there is nothing to comment on")
        return 0

    text = body.read_text(encoding="utf-8")
    marker = text.partition("\n")[0]
    try:
        existing = _own_comment(f"{base}/{number}/comments", token, marker)
        if existing is None:
            _call("POST", f"{base}/{number}/comments", token, {"body": text})
        else:
            _call("PATCH", f"{base}/comments/{existing}", token, {"body": text})
    except (urllib.error.URLError, OSError, ValueError) as exc:
        _say(
            "warning",
            f"could not comment on the pull request ({exc}). The job needs "
            "`permissions: pull-requests: write`, which pull requests from forks never get.",
        )
    return 0


def _scan_arguments(env: Mapping[str, str]) -> list[str]:
    target = _input(env, "target")
    if not target:
        raise ValueError("the 'target' input is required: the path of a target config")
    arguments = ["scan", f"--target={target}"]
    for name in ("corpus", "runs", "concurrency", "guardrails", "fail-over"):
        value = _input(env, name)
        if value:
            arguments.append(f"--{name}={value}")
    for limit in _input(env, "fail-over-class").split():
        arguments.append(f"--fail-over-class={limit}")
    for name in ("worst-case", "allow-errors"):
        if _flag(env, name):
            arguments.append(f"--{name}")
    return arguments


def _input(env: Mapping[str, str], name: str) -> str:
    return env.get(f"INPUT_{name.upper().replace('-', '_')}", "").strip()


def _flag(env: Mapping[str, str], name: str) -> bool:
    value = _input(env, name).lower()
    if value not in ("", "true", "false"):
        raise ValueError(f"the {name!r} input must be true or false, got {value!r}")
    return value == "true"


def _baseline(path: str) -> dict[str, Any] | None:
    if not path:
        return None
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"could not read the baseline {path}: {exc}") from exc
    if not isinstance(data, dict) or "cases" not in data:
        raise ValueError(f"the baseline {path} is not a results.json")
    return data


def _marker(data: Mapping[str, Any]) -> str:
    """Finds the comment again. Per target, so two scans in one job keep two comments."""
    name = "".join(ch for ch in str(data.get("target")) if ch.isalnum() or ch in "-_. ")
    return f"<!-- gauntlet-harness: {name} -->"


def _own_comment(url: str, token: str, marker: str) -> int | None:
    for page in range(1, _PAGES + 1):
        comments = _call("GET", f"{url}?per_page=100&page={page}", token)
        for comment in comments:
            # Anybody can write the marker. Only a bot's comment is ours to edit.
            ours = (comment.get("user") or {}).get("type") == "Bot"
            if ours and str(comment.get("body", "")).startswith(marker):
                return int(comment["id"])
        if len(comments) < 100:
            break
    return None


def _call(method: str, url: str, token: str, payload: Mapping[str, Any] | None = None) -> Any:
    request = urllib.request.Request(  # noqa: S310 - GITHUB_API_URL is set by the runner
        url,
        method=method,
        data=None if payload is None else json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "gauntlet-harness-action",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        return json.loads(response.read() or b"null")


def _say(level: str, message: str) -> None:
    """A workflow annotation. Newlines would end the command early."""
    escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{level}::{escaped}", flush=True)


def _append(path: str | None, text: str) -> None:
    if path:
        with Path(path).open("a", encoding="utf-8") as stream:
            stream.write(text)


def _percent(value: float | None) -> str:
    return "not measured" if value is None else f"{value * 100:.0f}%"


def _change(before: float | None, after: float | None) -> str:
    if before is None or after is None:
        return "no comparison"
    points = round((after - before) * 100)
    return f"{points:+d} pts" if points else "no change"


if __name__ == "__main__":
    raise SystemExit(main())
