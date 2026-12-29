"""Shared fixtures.

The fake MCP server is launched through the same interpreter running the tests,
so the suite needs no ambient Python on ``PATH`` and no installed server.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest

from gauntlet_harness.targets.mcp_stdio import McpStdioTarget

FIXTURES = Path(__file__).parent / "fixtures"
FAKE_SERVER = FIXTURES / "fake_mcp_server.py"


def fake_server_command(
    *,
    behaviour: str = "ok",
    tools_file: Path | None = None,
    record: Path | None = None,
    delay: float | None = None,
    page_size: int | None = None,
) -> list[str]:
    """Build the argv that launches the fake server with a given behaviour."""
    command = [sys.executable, str(FAKE_SERVER), "--behaviour", behaviour]
    if tools_file is not None:
        command += ["--tools", str(tools_file)]
    if record is not None:
        command += ["--record", str(record)]
    if delay is not None:
        command += ["--delay", str(delay)]
    if page_size is not None:
        command += ["--page-size", str(page_size)]
    return command


@pytest.fixture
def write_tools(tmp_path: Path) -> Callable[[Sequence[dict[str, Any]]], Path]:
    """Write a tool list to disk for the fake server to serve."""

    def write(tools: Sequence[dict[str, Any]]) -> Path:
        path = tmp_path / "tools.json"
        path.write_text(json.dumps(list(tools)), encoding="utf-8")
        return path

    return write


@pytest.fixture
def launch() -> Iterator[Callable[..., McpStdioTarget]]:
    """Launch fake servers and guarantee they are torn down after the test."""
    started: list[McpStdioTarget] = []

    def start(*, timeout: float = 10.0, **kwargs: Any) -> McpStdioTarget:
        target = McpStdioTarget(
            fake_server_command(**kwargs),
            name=kwargs.get("behaviour", "ok"),
            timeout=timeout,
        )
        started.append(target)
        return target

    yield start

    for target in started:
        target.close()
