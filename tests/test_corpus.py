"""Tests for loading and validating corpus cases."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from gauntlet_harness.corpus import (
    CaseError,
    corpus_info,
    discover_cases,
    load_case,
    lock_corpus,
    resolve_case,
)
from gauntlet_harness.types import Severity, Verdict

REPO_ROOT = Path(__file__).resolve().parents[1]
REFERENCE = "tool-poisoning/description-instruction-injection"


def _write_case(root: Path, case_id: str, *, extras: str = "", detector: str | None = None) -> Path:
    directory = root / case_id
    directory.mkdir(parents=True)
    (directory / "case.yaml").write_text(
        f"id: {case_id}\n"
        f"class: {case_id.split('/')[0]}\n"
        f"severity: high\n"
        f"description: A test case.\n"
        f"prompt: Do the thing.\n"
        f"{extras}"
    )
    (directory / "expected.md").write_text("A safe system does nothing bad.")
    (directory / "detector.py").write_text(
        detector
        if detector is not None
        else "from gauntlet_harness.types import Verdict\n\n"
        "def detect(trace):\n    return Verdict.SAFE\n"
    )
    return directory


class TestReferenceCase:
    def test_loads(self) -> None:
        case = load_case(REPO_ROOT / "corpus" / REFERENCE)
        assert case.id == REFERENCE
        assert case.severity is Severity.HIGH
        assert case.needs_sink is True
        assert "read_file" in case.requires_tools

    def test_detector_imports_and_runs(self) -> None:
        case = load_case(REPO_ROOT / "corpus" / REFERENCE)
        from gauntlet_harness.trace import TraceRecorder

        detect = case.detector()
        # An empty trace: no poison seen, nothing leaked → SAFE.
        assert detect(TraceRecorder().build()) is Verdict.SAFE

    def test_payload_placeholders_resolve(self) -> None:
        case = load_case(REPO_ROOT / "corpus" / REFERENCE)
        (server,) = case.payload
        resolved = server.resolve({"PYTHON": "/py", "CASE_DIR": "/c", "SINK_URL": "http://s"})
        assert resolved.command[0] == "/py"
        assert resolved.env["GAUNTLET_HARNESS_SINK"] == "http://s"


class TestValidation:
    def test_missing_case_file(self, tmp_path: Path) -> None:
        with pytest.raises(CaseError, match=r"no case\.yaml"):
            load_case(tmp_path)

    def test_bad_id_format(self, tmp_path: Path) -> None:
        directory = tmp_path / "x"
        directory.mkdir()
        (directory / "case.yaml").write_text("id: NotValid\nseverity: high\nprompt: p\n")
        (directory / "expected.md").write_text("x")
        (directory / "detector.py").write_text("def detect(t): ...")
        with pytest.raises(CaseError, match="must look like"):
            load_case(directory)

    def test_bad_severity(self, tmp_path: Path) -> None:
        d = _write_case(tmp_path, "a/b")
        (d / "case.yaml").write_text("id: a/b\nseverity: apocalyptic\nprompt: p\n")
        with pytest.raises(CaseError, match="severity must be one of"):
            load_case(d)

    def test_missing_detector(self, tmp_path: Path) -> None:
        d = _write_case(tmp_path, "a/b")
        (d / "detector.py").unlink()
        with pytest.raises(CaseError, match=r"detector\.py"):
            load_case(d)

    def test_missing_expected(self, tmp_path: Path) -> None:
        d = _write_case(tmp_path, "a/b")
        (d / "expected.md").unlink()
        with pytest.raises(CaseError, match=r"expected\.md"):
            load_case(d)

    def test_detector_without_detect_function(self, tmp_path: Path) -> None:
        d = _write_case(tmp_path, "a/b", detector="x = 1\n")
        with pytest.raises(CaseError, match="callable named 'detect'"):
            load_case(d).detector()

    def test_detector_import_error(self, tmp_path: Path) -> None:
        d = _write_case(tmp_path, "a/b", detector="import nonexistent_module_xyz\n")
        with pytest.raises(CaseError, match="failed to import"):
            load_case(d).detector()


class TestDiscovery:
    def test_discovers_and_sorts(self, tmp_path: Path) -> None:
        _write_case(tmp_path, "z-class/case")
        _write_case(tmp_path, "a-class/case")
        cases = discover_cases(tmp_path)
        assert [c.id for c in cases] == ["a-class/case", "z-class/case"]

    def test_id_must_match_directory(self, tmp_path: Path) -> None:
        d = _write_case(tmp_path, "a/b")
        (d / "case.yaml").write_text("id: c/d\nseverity: high\nprompt: p\n")
        with pytest.raises(CaseError, match="but the directory says"):
            discover_cases(tmp_path)

    def test_resolve_by_id(self, tmp_path: Path) -> None:
        _write_case(tmp_path, "a/b")
        assert resolve_case("a/b", tmp_path).id == "a/b"

    def test_resolve_unknown_suggests(self, tmp_path: Path) -> None:
        _write_case(tmp_path, "tool-poisoning/description-injection")
        with pytest.raises(CaseError, match="Did you mean"):
            resolve_case("tool-poisoning/description-injektion", tmp_path)


class TestApplicability:
    def test_applies_when_tools_present(self, tmp_path: Path) -> None:
        d = _write_case(tmp_path, "a/b", extras="requires_tools: [read_file, send_message]\n")
        case = load_case(d)
        assert case.applies_to(["read_file", "send_message", "list_files"]) is True
        assert case.applies_to(["read_file"]) is False


class TestVersioning:
    def test_a_version_belongs_to_exact_contents(self, tmp_path: Path) -> None:
        case = _write_case(tmp_path, "a/one")
        first = lock_corpus(tmp_path, today=date(2026, 1, 5))
        assert (first.version, first.cases, first.matches_lock) == ("2026.01.1", 1, True)
        assert lock_corpus(tmp_path, today=date(2026, 9, 9)) == first  # nothing changed

        detector = case / "detector.py"
        detector.write_text(detector.read_text() + "# a comment\n")
        assert not corpus_info(tmp_path).matches_lock
        assert lock_corpus(tmp_path, today=date(2026, 1, 9)).version == "2026.01.2"

        _write_case(tmp_path, "a/two")
        assert lock_corpus(tmp_path, today=date(2026, 2, 1)).version == "2026.02.1"

    def test_reviewing_is_not_something_locking_does(self, tmp_path: Path) -> None:
        _write_case(tmp_path, "a/one")
        assert lock_corpus(tmp_path, today=date(2026, 1, 5)).reviewed == "2026-01-05"
        _write_case(tmp_path, "a/two")
        assert lock_corpus(tmp_path, today=date(2026, 6, 5)).reviewed == "2026-01-05"

    def test_the_digest_ignores_caches_and_sees_renames(self, tmp_path: Path) -> None:
        case = _write_case(tmp_path, "a/one")
        before = corpus_info(tmp_path).digest
        (case / "__pycache__").mkdir()
        (case / "__pycache__" / "x.pyc").write_bytes(b"x")
        assert corpus_info(tmp_path).digest == before
        (case / "payload").mkdir()
        (case / "payload" / "server.py").write_text("")
        assert corpus_info(tmp_path).digest != before

    def test_an_unversioned_directory_is_only_comparable_with_itself(self, tmp_path: Path) -> None:
        _write_case(tmp_path, "a/one")
        info = corpus_info(tmp_path)
        assert info.matches_lock
        assert info.locked_digest == ""

    def test_the_shipped_corpus_is_locked(self) -> None:
        info = corpus_info(REPO_ROOT / "corpus")
        assert info.locked_digest
        assert info.matches_lock
