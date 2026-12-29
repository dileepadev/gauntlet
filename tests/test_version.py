"""The version is written in two places, and a release has to change both."""

from __future__ import annotations

import tomllib
from pathlib import Path

from gauntlet_harness import __version__

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"


def test_the_package_and_the_module_agree() -> None:
    project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    assert project["version"] == __version__
