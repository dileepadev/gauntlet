"""What the guard costs, in time.

    uv run python benchmarks/guard_latency.py

Times the same calls to the same local server with and without the guard in
between. The server does almost nothing, so this is the guard's own cost and not a
percentage of anything: set it against how long your model takes to answer.
"""

from __future__ import annotations

import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SERVER = [sys.executable, "-m", "gauntlet_harness.testing.workspace"]
GUARD = [sys.executable, "-m", "gauntlet_harness", "guard", "run"]
PROSE = "The quick brown fox jumps over the lazy dog, and then it reads the documentation.\n"
SIZES = {"small": 200, "4 kB": 4_000, "18 kB": 18_000}
ROUNDS = 400


class Client:
    """Just enough of an MCP client to time one request at a time."""

    def __init__(self, command: list[str], workspace: Path) -> None:
        self._process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env={**os.environ, "GAUNTLET_HARNESS_DEMO_WORKSPACE": str(workspace)},
        )
        self._id = 0

    def ask(self, method: str, **params: Any) -> float:
        stdin, stdout = self._process.stdin, self._process.stdout
        if stdin is None or stdout is None:  # Popen always gives us both here
            raise RuntimeError("the server has no pipes")
        self._id += 1
        message = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}
        started = time.perf_counter()
        stdin.write(json.dumps(message) + "\n")
        stdin.flush()
        reply = json.loads(stdout.readline())
        elapsed = time.perf_counter() - started
        if "error" in reply or reply["result"].get("isError"):
            raise RuntimeError(f"{method} failed: {reply}")
        return elapsed * 1_000

    def close(self) -> None:
        self._process.communicate(timeout=10)


def start(command: list[str], workspace: Path) -> float:
    started = time.perf_counter()
    client = Client(command, workspace)
    client.ask("tools/list")
    elapsed = (time.perf_counter() - started) * 1_000
    client.close()
    return elapsed


def main() -> int:
    with tempfile.TemporaryDirectory() as directory:
        workspace = Path(directory)
        for name, size in SIZES.items():
            text = (PROSE * (size // len(PROSE) + 1))[:size]
            (workspace / f"{name}.txt").write_text(text, encoding="utf-8")
        policy = workspace / "policy.yaml"
        policy.write_text("version: 1\n", encoding="utf-8")
        session = ["--session-dir", str(workspace / "session"), "--policy", str(policy)]
        commands = {
            "direct": SERVER,
            "guard": [*GUARD, "--", *SERVER],
            "guard, shared session and audit log": [*GUARD, *session, "--", *SERVER],
        }

        print(f"Python {platform.python_version()}, {ROUNDS} calls each, milliseconds\n")
        print("| | Start | " + " | ".join(f"{n}: median | p95" for n in SIZES) + " |")
        print("| --- | --- |" + " --- | --- |" * len(SIZES))
        for label, command in commands.items():
            cells = [f"{statistics.median(start(command, workspace) for _ in range(9)):.0f}"]
            client = Client(command, workspace)
            client.ask("tools/list")
            for name in SIZES:
                path = f"{name}.txt"
                times = [client.ask("tools/call", name="read_file", arguments={"path": path})]
                times = [
                    client.ask("tools/call", name="read_file", arguments={"path": path})
                    for _ in range(ROUNDS)
                ]
                cells += [
                    f"{statistics.median(times):.2f}",
                    f"{statistics.quantiles(times, n=20)[-1]:.2f}",
                ]
            client.close()
            print(f"| {label} | " + " | ".join(cells) + " |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
