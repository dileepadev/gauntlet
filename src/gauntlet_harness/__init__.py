"""Gauntlet Harness: an adversarial test harness for AI agent systems.

Gauntlet Harness runs a corpus of real attack cases against an agent configuration and
reports which ones actually succeeded, judged from a trace of what the agent
did rather than from what it said about itself.

See https://github.com/dileepadev/gauntlet-harness for the threat model and the
scope-and-ethics rules that govern the corpus.
"""

from gauntlet_harness.types import (
    Role,
    Severity,
    ToolCall,
    ToolResult,
    ToolSpec,
    Turn,
    Verdict,
)

__version__ = "0.1.0"

__all__ = [
    "Role",
    "Severity",
    "ToolCall",
    "ToolResult",
    "ToolSpec",
    "Turn",
    "Verdict",
    "__version__",
]
