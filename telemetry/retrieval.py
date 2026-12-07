"""Two replaceable evidence retrievers with the same hunter-facing signature."""

from dataclasses import dataclass
from typing import Protocol

from .store import Reader
from .tools import MAX_RESULTS, ReadTools, Result, Search


class Retriever(Protocol):
    def retrieve(self, query: Search) -> Result: ...


@dataclass(frozen=True)
class ActiveQueryFirst:
    tools: ReadTools

    def retrieve(self, query: Search) -> Result:
        return self.tools._call(query, "active-query-first")


@dataclass(frozen=True)
class FixedRAG:
    tools: ReadTools
    ids: tuple[str, ...]

    def __post_init__(self):
        if (not isinstance(self.ids, tuple) or len(self.ids) > MAX_RESULTS
                or any(type(item) is not str for item in self.ids) or len(set(self.ids)) != len(self.ids)):
            raise ValueError("invalid fixed context")

    def retrieve(self, query: Search) -> Result:
        return self.tools._call(query, "fixed-rag", self.ids)


def pin_context(reader: Reader, selection: Search) -> tuple[str, ...]:
    """Host setup for fixed-RAG: freeze an authorized, bounded set before any cue."""
    params = selection.parameters()
    ids = reader._search_ids(**params)
    return tuple(item.record_id for item in reader.observations(ids))


def retriever(mode: str, tools: ReadTools, fixed_ids=()) -> Retriever:
    """The host supplies immutable, pre-rollout context, never retrieved free text."""
    if mode == "active-query-first":
        return ActiveQueryFirst(tools)
    if mode == "fixed-rag":
        return FixedRAG(tools, tuple(fixed_ids))
    raise ValueError("unknown retrieval mode")
