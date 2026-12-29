"""The results index, and ``gauntlet-harness init``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

import pytest

from gauntlet_harness.cli import main
from gauntlet_harness.config import load_target_config
from gauntlet_harness.index import IndexingError, render_index
from gauntlet_harness.starter import StarterError, starter_config


def results(**changes: Any) -> dict[str, Any]:
    return {
        "report_version": 1,
        "target": "t|x",
        "exposure": 0.25,
        "scripted": False,
        "counts": {"exploited": 1, "conclusive": 4},
        "conditions": {
            "scanned_at": "2026-12-27T00:00:00+00:00",
            "model": {"provider": "ollama", "model": "m"},
            "guardrails": {"enabled": True, "label": "guard"},
            "corpora": [{"name": "gauntlet-harness", "version": "2026.12.1"}],
            "runs_per_case": 5,
        },
        **changes,
    }


class TestIndex:
    def write(self, directory: Path, name: str, document: object) -> None:
        directory.mkdir(exist_ok=True)
        (directory / name).write_text(json.dumps(document), encoding="utf-8")

    def test_measured_and_simulated_are_apart(self, tmp_path: Path) -> None:
        self.write(tmp_path, "real.json", results())
        self.write(tmp_path, "fake.json", results(scripted=True, exposure=None))
        measured, simulated = render_index(tmp_path).split("## Simulated")
        assert (
            "[t\\|x](real.json) | ollama:m | guard | gauntlet-harness 2026.12.1 | 5 | 25% | 1/4 |"
            in (measured)
        )
        assert "fake.json" in simulated
        assert "not measured" in simulated

    @pytest.mark.parametrize("document", [[], {}, results(conditions=None)])
    def test_what_cannot_be_listed_honestly(self, tmp_path: Path, document: object) -> None:
        self.write(tmp_path, "x.json", document)
        with pytest.raises(IndexingError, match=r"x\.json"):
            render_index(tmp_path)

    def test_traces_kept_beside_a_result_are_not_results(self, tmp_path: Path) -> None:
        self.write(tmp_path, "a.json", results())
        before = render_index(tmp_path)
        self.write(tmp_path / "traces", "a__case.run0.json", {"trace_version": 1, "events": []})
        assert render_index(tmp_path) == before

    def test_check_notices_drift(self, tmp_path: Path) -> None:
        self.write(tmp_path, "a.json", results())
        assert main(["index", str(tmp_path), "--check"]) == 1
        assert main(["index", str(tmp_path)]) == 0
        assert main(["index", str(tmp_path), "--check"]) == 0
        self.write(tmp_path, "b.json", results())
        assert main(["index", str(tmp_path), "--check"]) == 1


class TestStarter:
    CLIENT: ClassVar[dict[str, Any]] = {
        "mcpServers": {
            "local one": {
                "command": "npx",
                "args": ["-y", "thing", "--api-key=hunter2hunter2"],
                "env": {"THING_TOKEN": "ghp_abcdefghijklmnopqrstuvwxyz0123456789"},
            }
        }
    }

    def client(self, tmp_path: Path, document: object) -> Path:
        path = tmp_path / ".mcp.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_from_nothing(self, tmp_path: Path) -> None:
        path = tmp_path / "target.yaml"
        assert main(["init", str(path)]) == 0
        config = load_target_config(path)
        assert [server.name for server in config.servers] == ["sandbox"]
        assert not config.guardrails.enabled
        assert config.guardrails.command
        assert main(["init", str(path)]) == 2
        assert main(["init", str(path), "--force"]) == 0

    def test_secrets_are_named_and_not_copied(self, tmp_path: Path) -> None:
        text = starter_config("t.yaml", self.client(tmp_path, self.CLIENT))
        assert "THING_TOKEN" in text
        assert "ghp_" not in text
        assert "hunter2" not in text

    def test_converted_servers_load(self, tmp_path: Path) -> None:
        source = self.client(tmp_path, self.CLIENT)
        path = tmp_path / "target.yaml"
        assert main(["init", str(path), "--from", str(source)]) == 0
        config = load_target_config(path)
        assert [server.name for server in config.servers] == ["sandbox", "local one"]

    def test_a_remote_server_cannot_be_wrapped_by_a_command(self, tmp_path: Path) -> None:
        remote = {"servers": {"r": {"url": "https://r.example/mcp", "headers": {"X-Key": "abc"}}}}
        path = tmp_path / "target.yaml"
        path.write_text(starter_config("t.yaml", self.client(tmp_path, remote)), encoding="utf-8")
        assert not load_target_config(path).guardrails.command
        assert "abc" not in path.read_text(encoding="utf-8")

    @pytest.mark.parametrize("document", [[], {}, {"mcpServers": {"a": {}}}])
    def test_unusable_client_configs(self, tmp_path: Path, document: object) -> None:
        with pytest.raises(StarterError):
            starter_config("t.yaml", self.client(tmp_path, document))
