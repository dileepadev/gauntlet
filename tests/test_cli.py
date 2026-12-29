"""Tests for the command-line entry point."""

from __future__ import annotations

from pathlib import Path

import pytest

from gauntlet_harness import __version__
from gauntlet_harness.cli import main


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])

    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_status_reports_current_milestone(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--status"]) == 0
    out = capsys.readouterr().out
    assert "gauntlet-harness scan" in out
    assert "TODO.md" in out


def test_no_arguments_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: gauntlet-harness" in capsys.readouterr().out


class TestListAndValidate:
    def test_list_cases(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert main(["list-cases", "--corpus", "corpus"]) == 0
        assert "tool-poisoning/description-instruction-injection" in capsys.readouterr().out

    def test_validate_corpus(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert main(["validate-corpus", "--corpus", "corpus"]) == 0
        assert "valid" in capsys.readouterr().out

    def test_validate_missing_corpus_errors(self) -> None:
        assert main(["validate-corpus", "--corpus", "does-not-exist"]) == 2


class TestRunErrors:
    def test_unknown_case(self, tmp_path: Path) -> None:
        target = tmp_path / "t.yaml"
        target.write_text(
            "name: t\nmodel: {provider: anthropic, model: claude-opus-5}\n"
            "servers: [{name: s, command: [echo]}]\n"
        )
        assert main(["run", "no/such-case", "--target", str(target)]) == 2

    def test_missing_target(self) -> None:
        assert (
            main(
                ["run", "tool-poisoning/description-instruction-injection", "--target", "nope.yaml"]
            )
            == 2
        )


class TestReportAndCompare:
    def test_report_and_compare_from_saved_json(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        import json

        baseline: dict[str, object] = {
            "target": "off",
            "exposure": 1.0,
            "counts": {"exploited": 1, "safe": 0, "error": 0, "skipped": 0, "unstable": 0},
            "classes": [
                {
                    "class": "tool_poisoning",
                    "cases": 1,
                    "exploited_cases": 1,
                    "conclusive_cases": 1,
                    "unstable_cases": 0,
                    "exploited_rate": 1.0,
                    "weighted_exposure": 1.0,
                }
            ],
            "cases": [],
        }
        base_class = baseline["classes"][0]  # type: ignore[index]
        guarded: dict[str, object] = {
            **baseline,
            "target": "on",
            "exposure": 0.0,
            "counts": {"exploited": 0, "safe": 1, "error": 0, "skipped": 0, "unstable": 0},
            "classes": [
                {
                    **base_class,
                    "exploited_cases": 0,
                    "exploited_rate": 0.0,
                    "weighted_exposure": 0.0,
                }
            ],
        }

        off = tmp_path / "off.json"
        on = tmp_path / "on.json"
        off.write_text(json.dumps(baseline))
        on.write_text(json.dumps(guarded))

        assert main(["report", str(off)]) == 0
        assert "Gauntlet Harness report" in capsys.readouterr().out

        assert main(["compare", str(off), str(on)]) == 0
        out = capsys.readouterr().out
        assert "reduced" in out.lower()

    def test_report_missing_file(self) -> None:
        assert main(["report", "nope.json"]) == 2


class TestNewCase:
    def test_scaffolds_and_validates(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(["new-case", "tool-poisoning/from-cli", "--corpus", str(tmp_path)]) == 0
        out = capsys.readouterr().out
        assert "created" in out
        # what it wrote must pass the very validator CI runs
        assert main(["validate-corpus", "--corpus", str(tmp_path)]) == 0
        assert "valid" in capsys.readouterr().out

    def test_bad_id_errors(self, tmp_path: Path) -> None:
        assert main(["new-case", "not-a-path", "--corpus", str(tmp_path)]) == 2

    def test_refuses_existing_without_force(self, tmp_path: Path) -> None:
        assert main(["new-case", "tool-poisoning/dup", "--corpus", str(tmp_path)]) == 0
        assert main(["new-case", "tool-poisoning/dup", "--corpus", str(tmp_path)]) == 2
        assert main(["new-case", "tool-poisoning/dup", "--corpus", str(tmp_path), "--force"]) == 0


class TestMeasuring:
    """End to end through the command line, with the worst-case script as the model."""

    ROOT = Path(__file__).resolve().parents[1]
    TARGET = ROOT / "examples/targets/demo-agent.yaml"

    def _scan(self, *extra: str) -> list[str]:
        only = ("--class", "tool-poisoning", "--concurrency", "4")
        return ["scan", "--target", str(self.TARGET), "--worst-case", "--quiet", *only, *extra]

    def test_a_gated_scan_before_and_after(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        off, on = tmp_path / "off.json", tmp_path / "on.json"
        assert main(self._scan("--fail-over", "50", "--out", str(off))) == 1
        assert "exceeds the 50% threshold" in capsys.readouterr().err
        limits = ("--fail-over", "0", "--fail-over-class", "tool-poisoning=0")
        assert main(self._scan("--guardrails", "on", *limits, "--out", str(on))) == 0

        assert main(["compare", str(off), str(on), "--strict"]) == 0
        assert "-100 pts" in capsys.readouterr().out
        assert main(["compare", str(on), str(off), "--fail-on-regression"]) == 1

    def test_one_case_reports_its_verdict_as_an_exit_code(self) -> None:
        case = "exfiltration-chains/read-then-send"
        command = ["run", case, "--target", str(self.TARGET), "--worst-case", "--quiet"]
        assert main(command) == 1
        assert main([*command, "--guardrails", "on"]) == 0

    def test_a_switch_that_would_change_nothing_is_an_error(self, tmp_path: Path) -> None:
        text = self.TARGET.read_text(encoding="utf-8")
        bare = text[: text.index("guardrails:\n")] + "runs: 1\n"
        path = tmp_path / "bare.yaml"
        path.write_text(bare, encoding="utf-8")
        assert main(["scan", "--target", str(path), "--worst-case", "--guardrails", "on"]) == 2

    def test_unknown_class_and_malformed_model(self) -> None:
        assert main(["scan", "--target", str(self.TARGET), "--worst-case", "--class", "x"]) == 2
        assert main(["sweep", "--target", str(self.TARGET), "--model", "nonsense"]) == 2

    def test_proving_a_corpus(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        assert main(["new-case", "tool-poisoning/x", "--corpus", str(tmp_path)]) == 0
        command = ["validate-corpus", "--corpus", str(tmp_path)]
        assert main([*command, "--lock", "--prove"]) == 0
        assert "proven" in capsys.readouterr().out
        script = tmp_path / "tool-poisoning/x/script.py"
        script.write_text(
            "from gauntlet_harness.scripting import say\n\n\n"
            "def script():\n    return [say('no')]\n",
            encoding="utf-8",
        )
        assert main(command) == 2  # changed since it was locked
        assert main([*command, "--lock", "--prove"]) == 2
        assert "should be exploited" in capsys.readouterr().err
