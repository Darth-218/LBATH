from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .errors import HuntError


class FallbackRung(str, Enum):
    REPAIR = "repair"
    DETERMINISTIC = "deterministic_controller"
    ABSTAIN = "abstain"


@dataclass(frozen=True)
class FallbackAction:
    rung: FallbackRung
    action: dict[str, Any]
    reason: str


def next_fallback(err: HuntError, *, attempted_repair: bool) -> FallbackAction:
    """Deterministic fallback ladder for suspect/failed steps."""
    if not attempted_repair and err.fallback:
        return FallbackAction(
            FallbackRung.REPAIR,
            {"kind": "repair", "error": err.code.value},
            "retry with canonical repair prompt",
        )
    if err.fallback:
        return FallbackAction(
            FallbackRung.DETERMINISTIC,
            {"kind": "search", "mode": "time_window_only"},
            "deterministic bounded search fallback",
        )
    return FallbackAction(
        FallbackRung.ABSTAIN,
        {"kind": "abstain", "error": err.code.value},
        "no safe fallback; abstain",
    )
