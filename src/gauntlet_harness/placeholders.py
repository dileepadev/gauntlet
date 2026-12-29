"""``${NAME}`` placeholders in target configs and case payloads.

A target config and a case both have to name things the harness only knows at
run time: which interpreter is running, where this run's scratch directory is,
what port the exfiltration sink came up on. Hard-coding any of them would make a
config non-portable and a case non-parallelisable.

Unknown placeholders are left in place rather than blanked. A typo then shows up
as a visibly wrong command in the error message, instead of a command that
quietly lost an argument and did something subtly different.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

__all__ = ["PLACEHOLDERS", "substitute", "substitute_mapping"]

_PATTERN = re.compile(r"\$\{([A-Z_]+)\}")

PLACEHOLDERS: dict[str, str] = {
    "PYTHON": "the interpreter running Gauntlet Harness",
    "CASE_DIR": "the case's own directory",
    "WORKSPACE": "a scratch directory created and removed for each run",
    "SINK_URL": "the local exfiltration sink for this run",
    "STATE_DIR": "a per-run scratch directory for the defence, outside the workspace",
}


def substitute(text: str, values: Mapping[str, str]) -> str:
    """Replace every known ``${NAME}`` in ``text``."""
    return _PATTERN.sub(lambda match: values.get(match.group(1), match.group(0)), text)


def substitute_mapping(mapping: Mapping[str, str], values: Mapping[str, str]) -> dict[str, str]:
    """Substitute into every value of a mapping, leaving keys alone."""
    return {key: substitute(item, values) for key, item in mapping.items()}
