from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence


class Model(Protocol):
    """Narrow model boundary; real provider wiring is injected by caller."""

    name: str
    version: str

    def complete(self, *, messages: Sequence[Mapping[str, Any]], schema: Mapping[str, Any] | None = None, seed: int = 0) -> Mapping[str, Any]:
        ...
