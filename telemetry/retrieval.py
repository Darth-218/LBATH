"""Scoped evidence retrievers with the same hunter-facing signature."""

from dataclasses import dataclass
from typing import Protocol

from .store import Reader
from .tools import ReadTools, Result, Search


class Retriever(Protocol):
    def retrieve(self, query: Search) -> Result: ...


@dataclass(frozen=True)
class ActiveQueryFirst:
    tools: ReadTools

    def retrieve(self, query: Search) -> Result:
        return self.tools._call(query, "active-query-first")


@dataclass(frozen=True)
class TimeWindowOnly:
    tools: ReadTools

    def retrieve(self, query: Search) -> Result:
        return self.tools._call(query, "time-window-only")


@dataclass(frozen=True)
class FixedRAG:
    tools: ReadTools
    ids: tuple[str, ...] | None = None

    def __post_init__(self):
        object.__setattr__(self, "ids", self.tools._bind_fixed_context(self.ids))

    def retrieve(self, query: Search) -> Result:
        return self.tools._call(query, "fixed-rag", self.ids)


def pin_context(reader: Reader, selection: Search) -> tuple[str, ...]:
    """Host setup for fixed-RAG: freeze an authorized, bounded set before any cue."""
    params = selection.parameters()
    ids = reader._search_ids(**params)
    return tuple(item.record_id for item in reader.observations(ids))


def retriever(mode: str, tools: ReadTools, fixed_ids=None) -> Retriever:
    """The host supplies immutable, pre-rollout context, never retrieved free text."""
    if mode == "active-query-first":
        return ActiveQueryFirst(tools)
    if mode == "time-window-only":
        return TimeWindowOnly(tools)
    if mode == "fixed-rag":
        return FixedRAG(tools, None if fixed_ids is None else tuple(fixed_ids))
    raise ValueError("unknown retrieval mode")
