"""The Action's two steps, run the way the runner runs them."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import Any, ClassVar

import pytest
import yaml

from gauntlet_harness.github_action import comment_body, post_comment, run_scan

ROOT = Path(__file__).resolve().parents[1]
CASE = "exfiltration-chains"


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    return {
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"),
        "INPUT_TARGET": str(ROOT / "examples/targets/demo-agent.yaml"),
        "INPUT_CORPUS": str(_small_corpus(tmp_path)),
        "INPUT_WORST_CASE": "true",
    }


def _small_corpus(tmp_path: Path) -> Path:
    import shutil

    name = "exfiltration-chains/read-then-send"
    shutil.copytree(ROOT / "corpus" / name, tmp_path / "corpus" / name)
    return tmp_path / "corpus"


def _outputs(env: dict[str, str]) -> dict[str, str]:
    lines = Path(env["GITHUB_OUTPUT"]).read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines)


class TestScan:
    def test_over_the_limit_fails_and_still_reports(self, env: dict[str, str]) -> None:
        assert run_scan({**env, "INPUT_FAIL_OVER": "10"}) == 1
        outputs = _outputs(env)
        assert outputs["exposure"] == "100.0"
        assert "❌" in Path(outputs["comment"]).read_text(encoding="utf-8")
        assert Path(outputs["results"]).is_file()
        assert Path(env["GITHUB_STEP_SUMMARY"]).is_file()

    def test_regressions_against_a_baseline(self, env: dict[str, str], tmp_path: Path) -> None:
        assert run_scan({**env, "INPUT_GUARDRAILS": "on", "INPUT_FAIL_OVER": "0"}) == 0
        baseline = tmp_path / "baseline.json"
        baseline.write_bytes(Path(_outputs(env)["results"]).read_bytes())
        again = {**env, "INPUT_BASELINE": str(baseline)}
        assert run_scan(again) == 0
        assert run_scan({**again, "INPUT_FAIL_ON_REGRESSION": "true"}) == 1

    def test_report_text_cannot_give_the_runner_orders(
        self, env: dict[str, str], capsys: pytest.CaptureFixture[str]
    ) -> None:
        run_scan(env)
        out = capsys.readouterr().out
        token = re.search(r"^::stop-commands::(\w+)$", out, re.MULTILINE)
        assert token is not None
        assert (
            out.index(token.group(0))
            < out.index("# Gauntlet Harness report")
            < out.index(f"::{token.group(1)}::")
        )

    @pytest.mark.parametrize(
        "change",
        [
            {"GITHUB_EVENT_NAME": "pull_request_target"},
            {"INPUT_TARGET": ""},
            {"INPUT_WORST_CASE": "yes"},
            {"INPUT_BASELINE": "/no/such/file"},
            {"INPUT_FAIL_OVER": "200"},
        ],
    )
    def test_refusals(self, env: dict[str, str], change: dict[str, str]) -> None:
        try:
            code = run_scan({**env, **change})
        except SystemExit as exc:  # argparse
            code = int(exc.code or 0)
        assert code == 2
        assert not Path(env["GITHUB_OUTPUT"]).exists()


class TestBody:
    DATA: ClassVar[dict[str, Any]] = {
        "target": "t",
        "exposure": 0.5,
        "counts": {"exploited": 1},
        "classes": [{"class": "a", "weighted_exposure": 0.5}],
        "cases": [
            {
                "case": {"id": "a/b"},
                "rate": 1.0,
                "verdict": "exploited",
                "evidence": ["tool_call x @someone"],
            }
        ],
    }

    def test_nobody_is_mentioned(self) -> None:
        assert not re.search(r"@\w", comment_body(self.DATA, passed=True))

    def test_delta_and_new_findings(self) -> None:
        before = json.loads(json.dumps(self.DATA))
        before["exposure"] = before["classes"][0]["weighted_exposure"] = 0.0
        before["cases"][0].update(rate=0.0, verdict="safe")
        body = comment_body(self.DATA, before, passed=False)
        assert "50% exposure (+50 pts)" in body
        assert "**Newly exploited:** `a/b`" in body

    def test_a_long_report_is_left_out(self) -> None:
        data = {**self.DATA, "cases": self.DATA["cases"] * 2_000}
        assert len(comment_body(data, passed=True)) < 65_536


class _GitHub:
    """The three endpoints the comment step uses."""

    def __init__(self) -> None:
        self.comments: list[dict[str, Any]] = []
        self.requests: list[str] = []
        self.status = 200
        api = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                pass

            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length)) if length else {}
                api.requests.append(f"{self.command} {self.path}")
                if self.command == "POST":
                    bot = {"type": "Bot"}
                    api.comments.append({"id": len(api.comments) + 1, "user": bot, **payload})
                elif self.command == "PATCH":
                    number = int(self.path.rsplit("/", 1)[1])
                    api.comments[number - 1].update(payload)
                data = json.dumps(api.comments if self.command == "GET" else {}).encode()
                self.send_response(api.status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PATCH = _handle  # noqa: N815

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def github() -> Iterator[_GitHub]:
    api = _GitHub()
    yield api
    api.server.shutdown()
    api.server.server_close()


class TestComment:
    @pytest.fixture
    def env(self, tmp_path: Path, github: _GitHub) -> dict[str, str]:
        event = tmp_path / "event.json"
        event.write_text(json.dumps({"pull_request": {"number": 7}}), encoding="utf-8")
        body = tmp_path / "comment.md"
        body.write_text("<!-- gauntlet-harness: t -->\nfirst", encoding="utf-8")
        return {
            "GAUNTLET_HARNESS_COMMENT": str(body),
            "GITHUB_EVENT_PATH": str(event),
            "GITHUB_API_URL": f"http://127.0.0.1:{github.server.server_port}",
            "GITHUB_REPOSITORY": "o/r",
            "GITHUB_TOKEN": "test-token",
        }

    def test_one_comment_is_kept_up_to_date(self, env: dict[str, str], github: _GitHub) -> None:
        body = Path(env["GAUNTLET_HARNESS_COMMENT"])
        assert post_comment(env) == 0
        body.write_text("<!-- gauntlet-harness: t -->\nsecond", encoding="utf-8")
        assert post_comment(env) == 0
        (comment,) = github.comments
        assert comment["body"].endswith("second")
        assert github.requests[1] == "POST /repos/o/r/issues/7/comments"

    def test_somebody_elses_comment_is_not_edited(
        self, env: dict[str, str], github: _GitHub
    ) -> None:
        planted = {"id": 1, "user": {"type": "User"}, "body": "<!-- gauntlet-harness: t -->\nmine"}
        github.comments.append(planted)
        post_comment(env)
        assert planted["body"] == "<!-- gauntlet-harness: t -->\nmine"
        assert len(github.comments) == 2

    def test_a_read_only_token_is_a_warning(
        self, env: dict[str, str], github: _GitHub, capsys: pytest.CaptureFixture[str]
    ) -> None:
        github.status = 403
        assert post_comment(env) == 0
        out = capsys.readouterr().out
        assert out.startswith("::warning::")
        assert "test-token" not in out

    def test_nothing_to_do(self, env: dict[str, str], github: _GitHub) -> None:
        assert post_comment({**env, "GAUNTLET_HARNESS_COMMENT": ""}) == 0
        Path(env["GITHUB_EVENT_PATH"]).write_text("{}", encoding="utf-8")
        assert post_comment(env) == 0
        assert github.requests == []


class TestDefinition:
    ACTION = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))

    def test_no_input_reaches_a_shell(self) -> None:
        for step in self.ACTION["runs"]["steps"]:
            assert "${{" not in step.get("run", "")

    def test_the_scan_never_sees_the_token(self) -> None:
        scan = next(step for step in self.ACTION["runs"]["steps"] if step.get("id") == "scan")
        assert "token" not in json.dumps(scan).lower()

    def test_every_input_is_used(self) -> None:
        steps = json.dumps(self.ACTION["runs"]["steps"])
        for name in self.ACTION["inputs"]:
            assert f"inputs.{name}" in steps, name
