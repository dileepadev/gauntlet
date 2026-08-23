"""Tests for the command-line entry point."""

from __future__ import annotations

from pathlib import Path

import pytest

from gauntlet import __version__
from gauntlet.cli import main


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])

    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_status_reports_current_milestone(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--status"]) == 0
    out = capsys.readouterr().out
    assert "gauntlet scan" in out
    assert "TODO.md" in out


def test_no_arguments_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 0
    assert "usage: gauntlet" in capsys.readouterr().out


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
        assert "Gauntlet report" in capsys.readouterr().out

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
