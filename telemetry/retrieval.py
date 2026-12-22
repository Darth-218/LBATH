"""Scoped evidence retrievers with the same hunter-facing signature."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from .store import Reader
from .tools import HuntSession, Result, Search


class Retriever(Protocol):
    def retrieve(self, query: Search) -> Result: ...


@dataclass(frozen=True, slots=True)
class _BoundRetriever:
    retrieve: Callable[[Search], Result]


def pin_context(reader: Reader, selection: Search) -> tuple[str, ...]:
    """Host setup for fixed-RAG: freeze an authorized, bounded set before any cue."""
    params = selection.parameters()
    ids = reader._search_ids(**params)
    return tuple(item.record_id for item in reader.observations(ids))


def retriever(mode: str, session: HuntSession, fixed_ids=None) -> Retriever:
    """Host setup: give the hunter only the selected, bounded retrieval call."""
    pinned = None
    if mode == "fixed-rag":
        pinned = session._bind_fixed_context(None if fixed_ids is None else tuple(fixed_ids))
    elif mode not in ("active-query-first", "time-window-only"):
        raise ValueError("unknown retrieval mode")
    return _BoundRetriever(session._bounded_search(mode, pinned))
