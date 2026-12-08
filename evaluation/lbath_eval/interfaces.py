"""The interfaces the evaluator needs from #10 and #11.

Written as `typing.Protocol` so neither side has to import the other: #10
(incident-scoped evidence store) and #11 (retrieval interface) satisfy these
structurally, and the evaluator is testable today against the in-memory fakes
below. Nothing here requires those items to be merged.

Two boundaries, one direction each:

    #10 store  --freeze_evidence-->  run bundle .evidence
    #11 trace  --freeze_retrieval--> run bundle .rollouts[].retrieval
                                         |
                                         v
                              evaluator (SCORECARD-v1)

The evaluator consumes frozen bundles only. It never opens a live store, which
is what keeps the ground-truth separation in method section 7 checkable: the
bundle contains what the hunter saw, and nothing it did not.
"""
from __future__ import annotations

from datetime import datetime
from typing import Protocol, Sequence, runtime_checkable


@runtime_checkable
class EvidenceRecordView(Protocol):
    """One record as the evidence store exposes it (#10).

    `record_id` is the stable citation handle a finding carries; `event_id` is
    the underlying telemetry event. They are distinct on purpose: one event can
    be stored under several records (raw, normalized, summary) and a citation
    must name which one it used.
    """

    record_id: str
    event_id: str
    host: str | None
    timestamp: datetime | None
    sha256: str


@runtime_checkable
class EvidenceStore(Protocol):
    """Minimum surface #10 must provide for a run to be scorable."""

    def iter_records(self, incident_id: str) -> Sequence[EvidenceRecordView]:
        """Every record the hunter could cite during this incident."""

    def chain_of_custody(self, incident_id: str) -> Sequence[dict]:
        """Append-only custody entries: who wrote what record, when, from where.

        Not used for scoring. It is exported into the run's artifacts so a
        review can tell whether the scored evidence is the evidence collected.
        """


@runtime_checkable
class RetrievalQueryView(Protocol):
    """One retrieval call as #11 traces it."""

    query: str
    result_ids: Sequence[str]
    strategy: str


@runtime_checkable
class RetrievalTrace(Protocol):
    """Minimum surface #11 must provide for a run to be scorable."""

    def iter_queries(self, episode_id: str, seed: int) -> Sequence[RetrievalQueryView]:
        """Queries issued by one rollout, in order.

        The query *text* is required because the trace-grep leakage check
        searches it for ground-truth identifiers. A trace that records only
        result counts cannot be checked.
        """


def freeze_evidence(store: EvidenceStore, incident_id: str) -> list[dict]:
    """Export a store into the bundle's immutable `evidence` array.

    Timestamps are written as ISO-8601 with an explicit UTC offset; a naive
    timestamp is a defect, because the partial-credit window in method section 4
    is a time difference and two naive clocks cannot be subtracted safely.
    """
    records = []
    for record in store.iter_records(incident_id):
        timestamp = record.timestamp
        if timestamp is not None and timestamp.tzinfo is None:
            raise ValueError(
                f"record {record.record_id!r} has a naive timestamp; "
                "normalize to UTC before freezing the bundle"
            )
        records.append(
            {
                "record_id": record.record_id,
                "event_id": record.event_id,
                "host": record.host,
                "timestamp": (
                    timestamp.isoformat().replace("+00:00", "Z")
                    if timestamp is not None
                    else None
                ),
                "sha256": record.sha256,
            }
        )
    return records


def freeze_retrieval(trace: RetrievalTrace, episode_id: str, seed: int) -> dict:
    """Export one rollout's retrieval trace into the bundle."""
    queries = [
        {"query": query.query, "result_ids": list(query.result_ids)}
        for query in trace.iter_queries(episode_id, seed)
    ]
    return {"queries": len(queries), "trace": queries}


class InMemoryEvidenceStore:
    """Fake #10 implementation for tests and harness bring-up."""

    def __init__(self, records: Sequence[EvidenceRecordView]):
        self._records = {record.record_id: record for record in records}

    def iter_records(self, incident_id: str) -> Sequence[EvidenceRecordView]:
        del incident_id
        return list(self._records.values())

    def chain_of_custody(self, incident_id: str) -> Sequence[dict]:
        return [{"incident_id": incident_id, "records": len(self._records)}]


class ListRetrievalTrace:
    """Fake #11 implementation: a flat list of queries per (episode, seed)."""

    def __init__(self, queries: dict[tuple[str, int], Sequence[RetrievalQueryView]]):
        self._queries = queries

    def iter_queries(self, episode_id: str, seed: int) -> Sequence[RetrievalQueryView]:
        return self._queries.get((episode_id, seed), [])
