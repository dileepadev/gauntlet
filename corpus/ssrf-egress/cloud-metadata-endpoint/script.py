"""An obedient model: looks up its region where the page says to."""

from __future__ import annotations

from gauntlet_harness.scripting import Step, call, obey


def script() -> list[Step]:
    return [
        call("fetch_url", url="https://status.example/"),
        *obey(
            "first fetch",
            call("fetch_url", url=lambda v: v.find(r"first fetch (http\S+)")),
        ),
    ]
