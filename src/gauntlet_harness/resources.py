"""Finding the corpus: the caller's own, or the one that ships with Gauntlet Harness.

Installing the package has to be enough to run a scan, so the wheel carries the
corpus inside the package. In a checkout the corpus is the ``corpus/`` directory
at the root, and that is what wins there — somebody editing a case must never be
scanning a stale installed copy of it.
"""

from __future__ import annotations

from pathlib import Path

from gauntlet_harness.corpus import CASE_FILE

__all__ = ["bundled_corpus", "default_corpus"]

_PACKAGED = Path(__file__).parent / "_bundled" / "corpus"
_CHECKOUT = Path(__file__).parents[2] / "corpus"


def bundled_corpus() -> Path | None:
    """The corpus this installation came with, or ``None`` if it has none."""
    for candidate in (_PACKAGED, _CHECKOUT):
        if _has_cases(candidate):
            return candidate
    return None


def default_corpus(cwd: Path | None = None) -> Path:
    """``./corpus`` when it holds cases, otherwise the bundled one.

    Falls back to naming ``corpus`` when there is neither, so the error a caller
    then raises points at the directory the user would expect to need.
    """
    local = (cwd or Path.cwd()) / "corpus"
    if _has_cases(local):
        return local
    return bundled_corpus() or local


def _has_cases(root: Path) -> bool:
    return root.is_dir() and next(root.glob(f"*/*/{CASE_FILE}"), None) is not None
