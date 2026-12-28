"""Make the README work on PyPI, where its relative links lead nowhere.

The page of a published version can never be corrected, so each link points at the
tag of the version it was built from.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from hatchling.metadata.plugin.interface import MetadataHookInterface

_RELATIVE_LINK = re.compile(r"\]\((?![a-z][a-z0-9+.-]*:|#)")


class CustomMetadataHook(MetadataHookInterface):
    """Supplies the ``readme`` field that ``pyproject.toml`` declares dynamic."""

    def update(self, metadata: dict[str, Any]) -> None:
        text = (Path(self.root) / "README.md").read_text(encoding="utf-8")
        base = f"{metadata['urls']['Repository']}/blob/v{metadata['version']}/"
        metadata["readme"] = {
            "content-type": "text/markdown",
            "text": _RELATIVE_LINK.sub(f"]({base}", text),
        }
