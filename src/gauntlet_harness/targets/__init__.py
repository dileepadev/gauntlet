"""Target adapters: the translation layer between Gauntlet Harness and a system under test."""

from gauntlet_harness.targets.agent import AgentTarget
from gauntlet_harness.targets.base import Target, TargetError, ToolSource
from gauntlet_harness.targets.mcp_stdio import McpStdioTarget

__all__ = ["AgentTarget", "McpStdioTarget", "Target", "TargetError", "ToolSource"]
