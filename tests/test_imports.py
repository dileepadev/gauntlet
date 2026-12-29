"""Every module has to be importable first.

Inside one test process whatever ran earlier has already loaded most of the
package, which hides import cycles. A command run in its own process has no such
luck, so each module is imported here with nothing of Gauntlet Harness loaded.
"""

from __future__ import annotations

import json
import subprocess
import sys

_IMPORT_EACH_FROM_COLD = """
import importlib, json, pkgutil, sys, traceback
import gauntlet_harness

names = [m.name for m in pkgutil.walk_packages(gauntlet_harness.__path__, "gauntlet_harness.")]
failed = {}
for name in names:
    if name.endswith("__main__") or "._bundled" in name:
        continue
    for loaded in [m for m in sys.modules if m.split(".")[0] == "gauntlet_harness"]:
        del sys.modules[loaded]
    try:
        importlib.import_module(name)
    except Exception:
        failed[name] = traceback.format_exc(limit=-1)
print(json.dumps({"tried": len(names), "failed": failed}))
"""


def test_every_module_can_be_imported_first() -> None:
    done = subprocess.run(
        [sys.executable, "-c", _IMPORT_EACH_FROM_COLD],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    result = json.loads(done.stdout)
    assert result["tried"] > 40
    assert result["failed"] == {}
