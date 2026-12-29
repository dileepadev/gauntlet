"""Deciding whether a scan should fail a build.

Kept apart from the CLI because the decision has more edges than "is the number
too big", and each one was once a way for a broken scan to look like a pass:

- a scan in which nothing was conclusive has no exposure, and no exposure is not
  a low exposure;
- a scan in which some cases crashed measured less than it was asked to;
- a class with a limit that produced no measurement has not met that limit.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from gauntlet_harness.score import Scoreboard

__all__ = ["Gate"]


@dataclass(frozen=True, slots=True)
class Gate:
    """The conditions a scan has to meet. Limits are percentages, 0 to 100."""

    fail_over: float | None = None
    class_limits: Mapping[str, float] = field(default_factory=dict)
    allow_errors: bool = False

    @property
    def is_set(self) -> bool:
        return self.fail_over is not None or bool(self.class_limits)

    def problems(self, board: Scoreboard) -> list[str]:
        """Every reason this scan does not pass, worded for a CI log."""
        if not self.is_set:
            return []
        if board.exposure is None:
            return [
                "nothing was conclusive, so there is no exposure to compare with the "
                "threshold. An unmeasured target does not pass."
            ]

        problems = []
        if self.fail_over is not None and _over(board.exposure, self.fail_over):
            problems.append(
                f"exposure {board.exposure * 100:.1f}% exceeds the {self.fail_over:g}% threshold"
            )
        measured = {item.attack_class: item.weighted_exposure for item in board.classes}
        for name, limit in sorted(self.class_limits.items()):
            exposure = measured.get(name)
            if exposure is None:
                problems.append(f"{name} has a {limit:g}% limit but no conclusive cases")
            elif _over(exposure, limit):
                problems.append(f"{name} exposure {exposure * 100:.1f}% exceeds its {limit:g}%")
        if board.error_cases and not self.allow_errors:
            problems.append(
                f"{board.error_cases} case(s) produced only errors and were not measured "
                "(--allow-errors accepts that)"
            )
        return problems


def _over(exposure: float, limit: float) -> bool:
    # Tolerates float noise, so an exposure of exactly 10% meets a 10% limit.
    return exposure * 100 > limit + 1e-9
