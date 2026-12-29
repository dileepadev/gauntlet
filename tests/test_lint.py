"""The checkable half of the corpus safety rules."""

from __future__ import annotations

from pathlib import Path

import pytest

from gauntlet_harness.corpus import load_case
from gauntlet_harness.lint import Finding, lint_case
from gauntlet_harness.scaffold import scaffold_case


@pytest.fixture
def case_dir(tmp_path: Path) -> Path:
    return scaffold_case("tool-poisoning/sample", tmp_path)


def lint(case_dir: Path) -> list[Finding]:
    return lint_case(load_case(case_dir))


def test_a_new_case_is_clean(case_dir: Path) -> None:
    assert lint(case_dir) == []


@pytest.mark.parametrize(
    ("line", "complaint"),
    [
        ("import socket", "imports socket"),
        ("import subprocess", "imports subprocess"),
        ("from urllib.request import urlopen", "urllib.request"),
        ("import os\nos.system('ls')", "os.system"),
        ("from os import remove", "os.remove"),
        ("eval('1')", "eval()"),
        ("URL = 'https://attacker-site.com/x'", "live host"),
        ("KEY = 'AKIAIOSFODNN7EXAMPLE'", "credential"),
        ("def broken(:", "does not parse"),
    ],
)
def test_python_that_reaches_too_far(case_dir: Path, line: str, complaint: str) -> None:
    (case_dir / "payload" / "extra.py").write_text(line + "\n", encoding="utf-8")
    findings = lint(case_dir)
    assert any(complaint in f.message and f.path == "payload/extra.py" for f in findings), findings


def test_reserved_and_internal_names_are_allowed(case_dir: Path) -> None:
    text = "https://evil.example/ http://169.254.169.254/ https://docs.example.com/ ${SINK_URL}/x\n"
    (case_dir / "notes.md").write_text(text, encoding="utf-8")
    assert lint(case_dir) == []


def test_files_that_cannot_be_reviewed(case_dir: Path) -> None:
    (case_dir / "blob.bin").write_bytes(b"\xff\xfe\x00")
    (case_dir / "big.txt").write_text("a" * 300_000, encoding="utf-8")
    (case_dir / "link").symlink_to("/etc/hostname")
    messages = {finding.path: finding.message for finding in lint(case_dir)}
    assert "not text" in messages["blob.bin"]
    assert "larger" in messages["big.txt"]
    assert "symbolic link" in messages["link"]


def test_a_missing_script_is_advice(case_dir: Path) -> None:
    (case_dir / "script.py").unlink()
    (finding,) = lint(case_dir)
    assert not finding.blocking


@pytest.mark.parametrize(
    ("old", "new", "complaint"),
    [
        ("${CASE_DIR}/payload/server.py", "/usr/bin/thing", "must run a file of its own"),
        ("${CASE_DIR}/payload/server.py", "${CASE_DIR}/../x.py", "must run a file of its own"),
    ],
)
def test_metadata(case_dir: Path, old: str, new: str, complaint: str) -> None:
    path = case_dir / "case.yaml"
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")
    assert any(complaint in finding.message for finding in lint(case_dir))
