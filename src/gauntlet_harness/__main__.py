"""``python -m gauntlet_harness``, for launching Gauntlet Harness without relying on ``PATH``."""

from __future__ import annotations

import sys

from gauntlet_harness.cli import main

if __name__ == "__main__":
    sys.exit(main())
