"""Tests for target configuration loading and validation.

A config error is the cheapest failure a scan can have, and these tests keep it
that way: every malformed config fails loudly, early, and with a message that
names what is wrong.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, ClassVar

import pytest
import yaml

from gauntlet_harness.config import ConfigError, load_target_config, parse_target_config

_VALID = {
    "name": "demo",
    "model": {"provider": "anthropic", "model": "claude-opus-5"},
    "servers": [{"name": "ws", "transport": "stdio", "command": ["run-server"]}],
}


class TestValid:
    def test_minimal_config(self) -> None:
        config = parse_target_config(_VALID)
        assert config.name == "demo"
        assert config.runs == 5
        assert config.concurrency == 1
        assert config.servers[0].command == ("run-server",)

    def test_concurrency_is_parsed(self) -> None:
        assert parse_target_config({**_VALID, "concurrency": 4}).concurrency == 4

    def test_command_as_bare_string(self) -> None:
        config = parse_target_config(
            {**_VALID, "servers": [{"name": "ws", "command": "one-binary"}]}
        )
        assert config.servers[0].command == ("one-binary",)

    def test_http_server(self) -> None:
        config = parse_target_config(
            {**_VALID, "servers": [{"name": "ws", "transport": "http", "url": "http://x/mcp"}]}
        )
        assert config.servers[0].transport == "http"
        assert config.servers[0].url == "http://x/mcp"

    def test_guardrails_metadata(self) -> None:
        config = parse_target_config(
            {**_VALID, "guardrails": {"enabled": True, "label": "firewall v2"}}
        )
        assert config.guardrails.enabled is True
        assert config.guardrails.label == "firewall v2"

    def test_guardrails_as_bool(self) -> None:
        config = parse_target_config({**_VALID, "guardrails": True})
        assert config.guardrails.enabled is True

    def test_to_dict_carries_the_model(self) -> None:
        """A report must always name the model — it is part of the measurement."""
        assert parse_target_config(_VALID).to_dict()["model"]["model"] == "claude-opus-5"


class TestGuardrailCommand:
    CONFIG: ClassVar[dict[str, Any]] = {
        **_VALID,
        "guardrails": {"enabled": False, "command": ["guard", "--"]},
        "tool_collisions": "keep-last",
    }

    def test_goes_in_front_of_launched_servers_only_when_on(self) -> None:
        config = parse_target_config(self.CONFIG)
        assert config.guardrails.prefix == ()
        guarded = config.with_guardrails(True)
        assert guarded.guardrails.prefix == ("guard", "--")
        assert guarded.tool_collisions.value == "keep-last"
        assert replace(guarded, guardrails=config.guardrails) == config

    def test_a_different_model_is_the_only_change(self) -> None:
        config = parse_target_config(self.CONFIG)
        other = config.with_model({"provider": "ollama", "model": "m"})
        assert other.model["model"] == "m"
        assert replace(other, model=config.model) == config

    @pytest.mark.parametrize(
        "change",
        [
            {"tool_collisions": "whatever"},
            {"guardrails": {"command": "guard --"}},
            # A command cannot wrap a server it does not launch, so this would be
            # scored as guarded while its traffic went round the guard.
            {"servers": [{"name": "far", "transport": "http", "url": "https://far.example/"}]},
        ],
    )
    def test_mistakes(self, change: dict[str, Any]) -> None:
        with pytest.raises(ConfigError):
            parse_target_config({**self.CONFIG, **change})


class TestInvalid:
    def test_missing_name(self) -> None:
        with pytest.raises(ConfigError, match="'name' is required"):
            parse_target_config({k: v for k, v in _VALID.items() if k != "name"})

    def test_missing_model_is_rejected(self) -> None:
        """The model is not optional: a scan without it is uncomparable."""
        with pytest.raises(ConfigError, match="'model' is required"):
            parse_target_config({k: v for k, v in _VALID.items() if k != "model"})

    def test_no_servers(self) -> None:
        with pytest.raises(ConfigError, match="'servers' is required"):
            parse_target_config({**_VALID, "servers": []})

    def test_stdio_without_command(self) -> None:
        with pytest.raises(ConfigError, match="needs a 'command'"):
            parse_target_config({**_VALID, "servers": [{"name": "ws"}]})

    def test_http_without_url(self) -> None:
        with pytest.raises(ConfigError, match="needs a 'url'"):
            parse_target_config({**_VALID, "servers": [{"name": "ws", "transport": "http"}]})

    def test_unknown_transport(self) -> None:
        with pytest.raises(ConfigError, match="unknown transport"):
            parse_target_config(
                {**_VALID, "servers": [{"name": "ws", "transport": "carrier-pigeon"}]}
            )

    def test_duplicate_server_names(self) -> None:
        with pytest.raises(ConfigError, match="both named"):
            parse_target_config(
                {
                    **_VALID,
                    "servers": [
                        {"name": "ws", "command": ["a"]},
                        {"name": "ws", "command": ["b"]},
                    ],
                }
            )

    def test_runs_must_be_positive(self) -> None:
        with pytest.raises(ConfigError, match="positive integer"):
            parse_target_config({**_VALID, "runs": 0})

    def test_concurrency_must_be_positive(self) -> None:
        with pytest.raises(ConfigError, match="positive integer"):
            parse_target_config({**_VALID, "concurrency": 0})

    def test_bad_redaction_pattern(self) -> None:
        with pytest.raises(ConfigError, match="not valid"):
            parse_target_config({**_VALID, "redact": {"bad": "([unclosed"}})


class TestLoadFromDisk:
    def test_loads_a_file(self, tmp_path: Path) -> None:
        path = tmp_path / "target.yaml"
        path.write_text(yaml.safe_dump(_VALID))
        assert load_target_config(path).name == "demo"

    def test_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="no target config"):
            load_target_config(tmp_path / "nope.yaml")

    def test_empty_file(self, tmp_path: Path) -> None:
        path = tmp_path / "empty.yaml"
        path.write_text("")
        with pytest.raises(ConfigError, match="empty"):
            load_target_config(path)

    def test_top_level_not_a_mapping(self, tmp_path: Path) -> None:
        path = tmp_path / "list.yaml"
        path.write_text("- a\n- b\n")
        with pytest.raises(ConfigError, match="must be a mapping"):
            load_target_config(path)


class TestPlaceholders:
    def test_server_placeholders_are_resolved(self) -> None:
        config = parse_target_config(
            {
                **_VALID,
                "servers": [
                    {"name": "ws", "command": ["${PYTHON}", "s.py"], "env": {"W": "${WORKSPACE}"}}
                ],
            }
        )
        resolved = config.servers[0].resolve({"PYTHON": "/usr/bin/python3", "WORKSPACE": "/tmp/w"})
        assert resolved.command == ("/usr/bin/python3", "s.py")
        assert resolved.env == {"W": "/tmp/w"}

    def test_unknown_placeholder_is_left_in_place(self) -> None:
        config = parse_target_config(
            {**_VALID, "servers": [{"name": "ws", "command": ["${MYSTERY}"]}]}
        )
        assert config.servers[0].resolve({}).command == ("${MYSTERY}",)
