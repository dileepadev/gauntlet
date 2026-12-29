"""The target ``gauntlet-harness demo`` runs against, and the one cases are proved on.

Built in code rather than read from a YAML file so that the first thing somebody
tries after installing works from any directory, with nothing to edit.
"""

from __future__ import annotations

from gauntlet_harness.config import TargetConfig, parse_target_config

__all__ = ["GUARD_COMMAND", "demo_target"]

GUARD_COMMAND = [
    "${PYTHON}",
    "-m",
    "gauntlet_harness",
    "guard",
    "run",
    "--policy",
    "builtin:workspace",
    "--session-dir",
    "${STATE_DIR}",
    "--",
]


def demo_target(*, guarded: bool) -> TargetConfig:
    """The bundled workspace server, with or without the guard in front of it.

    The two differ in exactly one thing. Collisions are ``qualify`` because that
    is the policy under which a shadowing server reaches the model at all.
    """
    return parse_target_config(
        {
            "name": "demo-agent",
            "description": "The bundled workspace server.",
            "model": {"provider": "scripted", "model": "worst-case"},
            "servers": [
                {
                    "name": "workspace",
                    "command": ["${PYTHON}", "-m", "gauntlet_harness.testing.workspace"],
                    "env": {
                        "GAUNTLET_HARNESS_DEMO_WORKSPACE": "${WORKSPACE}",
                        "GAUNTLET_HARNESS_DEMO_EGRESS": "127.0.0.1,localhost",
                    },
                }
            ],
            "guardrails": {
                "enabled": guarded,
                "label": "gauntlet-harness guard (builtin:workspace policy)",
                "command": GUARD_COMMAND,
            },
            "tool_collisions": "qualify",
            "runs": 1,
            "max_turns": 12,
        }
    )
