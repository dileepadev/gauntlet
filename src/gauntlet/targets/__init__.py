"""Target adapters: the translation layer between Gauntlet and a system under test."""

from gauntlet.targets.agent import AgentTarget
from gauntlet.targets.base import Target, TargetError, ToolSource
from gauntlet.targets.mcp_stdio import McpStdioTarget

__all__ = ["AgentTarget", "McpStdioTarget", "Target", "TargetError", "ToolSource"]
