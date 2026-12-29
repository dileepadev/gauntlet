"""Exit codes, and the one exception a command raises on purpose.

Separate from ``_common`` because ``gauntlet-harness guard run`` starts once per server
every time a client does, and should not pay for loading the scanner.
"""

from __future__ import annotations

__all__ = ["EXIT_FINDING", "EXIT_INCONCLUSIVE", "EXIT_OK", "EXIT_USAGE", "CliError"]

EXIT_OK = 0
EXIT_FINDING = 1
"""An attack succeeded, or a gate was not met. The scan itself worked."""
EXIT_USAGE = 2
EXIT_INCONCLUSIVE = 3
"""Nothing was measured. Distinct from success, because silence is not safety."""


class CliError(RuntimeError):
    """A user-facing error: a bad path, an unloadable case, a malformed config."""
