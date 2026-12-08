"""The only hunt-facing tool is a bounded search; SQL and writers stay on the host."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from enum import Enum

from .normalize import OBSERVATIONS, UTC, encode, utc_text
from .store import Observation, Reader, now

MAX_CALLS = 50
MAX_RESULTS = 50


@dataclass(frozen=True)
class Search:
    start: datetime
    end: datetime
    code: str | None = None
    limit: int = 10

    def parameters(self) -> dict:
        start, end = utc_text(self.start), utc_text(self.end)
        if start >= end or self.end.astimezone(UTC) - self.start.astimezone(UTC) > timedelta(hours=1):
            raise ValueError("expected a positive event window of at most one hour")
        if self.code is not None and (type(self.code) is not str or self.code not in OBSERVATIONS):
            raise ValueError("unknown observation code")
        if type(self.limit) is not int or not 1 <= self.limit <= MAX_RESULTS:
            raise ValueError("invalid result limit")
        return {"start": start, "end": end, "code": self.code, "limit": self.limit}


class Status(str, Enum):
    OK = "ok"
    INVALID = "invalid_request"
    DENIED = "denied"
    BUDGET = "budget_exhausted"
    TIMEOUT = "timeout"
    UNAVAILABLE = "backend_unavailable"
    INTEGRITY = "integrity_error"


@dataclass(frozen=True)
class Result:
    status: Status
    observations: tuple[Observation, ...] = ()
    truncated: bool = False

    def model_message(self) -> dict:
        return {"kind": "tool_result", "observations": [asdict(item) for item in self.observations]}


@dataclass(frozen=True)
class TraceEntry:
    query: str
    result_ids: tuple[str, ...]
    strategy: str
    status: str
    recorded: str


class UnverifiedTraceError(ValueError):
    """A public evaluator bundle cannot attest to the original query arguments."""


class ReadTools:
    def __init__(self, reader: Reader, hunt_id: str, episode_id: str, seed: int, max_calls: int = MAX_CALLS):
        """The harness binds the hunt identity and budget; neither is a tool argument."""
        if not hunt_id or not episode_id or type(seed) is not int:
            raise ValueError("invalid hunt binding")
        if type(max_calls) is not int or not 1 <= max_calls <= MAX_CALLS:
            raise ValueError("invalid hunt budget")
        self._db = reader._db
        self._hunt, self._episode, self._seed = hunt_id, episode_id, seed
        self._cap = max_calls
        scope = reader._scope()
        binding = encode({"context": reader._request | {"data_scope": scope}, "episode": episode_id,
                          "seed": seed, "max_calls": max_calls})
        with self._db:
            self._db.execute("""
                INSERT INTO hunts(id,binding,evidence_cutoff)
                VALUES (?,?,COALESCE(?,(SELECT COALESCE(MAX(ingest_seq),0) FROM records)))
                ON CONFLICT(id) DO NOTHING
            """, (hunt_id, binding, reader._cutoff))
            old_binding, cutoff = self._db.execute(
                "SELECT binding,evidence_cutoff FROM hunts WHERE id=?", (hunt_id,)
            ).fetchone()
            if old_binding != binding:
                raise PermissionError("hunt binding mismatch")
            if cutoff is None:
                raise ValueError("legacy hunt has no recorded evidence checkpoint")
            self.evidence = reader._at_checkpoint(cutoff)

    def _reserve(self, strategy: str, query: str):
        with self._db:
            charged = self._db.execute("UPDATE hunts SET used=used+1 WHERE id=? AND used<?",
                                       (self._hunt, self._cap)).rowcount
            status = "interrupted" if charged else Status.BUDGET.value
            seq = self._db.execute("""
                INSERT INTO calls(hunt,strategy,query,status,recorded) VALUES (?,?,?,?,?)
            """, (self._hunt, strategy, query, status, now())).lastrowid
        return seq, charged

    def search(self, query: Search) -> Result:
        return self._call(query, "search")

    def _call(self, query: Search, strategy: str, fixed_ids: tuple[str, ...] | None = None) -> Result:
        params = None
        if type(query) is Search:
            try:
                params = query.parameters()
            except (TypeError, ValueError, OverflowError):
                pass
        description = encode(params).decode() if params is not None else "<invalid>"
        try:
            seq, charged = self._reserve(strategy, description)
            try:
                self.evidence._scope()
                if not charged:
                    result = Result(Status.BUDGET)
                elif params is None:
                    result = Result(Status.INVALID)
                else:
                    limit = params["limit"]
                    if fixed_ids is None:
                        ids = self.evidence._search_ids(params["start"], params["end"], params["code"], limit + 1)
                        observations = self.evidence.observations(ids[:limit])
                    else:
                        ids = fixed_ids
                        observations = self.evidence.observations(ids)[:limit]
                    result = Result(Status.OK, observations, len(ids) > limit)
            except PermissionError:
                result = Result(Status.DENIED)
            except (ValueError, KeyError, TypeError):
                result = Result(Status.INTEGRITY)
            except (TimeoutError, sqlite3.OperationalError) as error:
                result = Result(self._backend_status(error))
            except OSError:
                result = Result(Status.UNAVAILABLE)
            with self._db:
                ids = [item.record_id for item in result.observations]
                self._db.execute("UPDATE calls SET status=?, ids=? WHERE seq=?",
                                 (result.status.value, json.dumps(ids), seq))
            return result
        except (sqlite3.Error, OSError) as error:
            # Never deliver evidence if reservation or durable audit is unavailable.
            return Result(self._backend_status(error))

    @staticmethod
    def _backend_status(error) -> Status:
        if isinstance(error, TimeoutError) or getattr(error, "sqlite_errorname", "") in ("SQLITE_BUSY", "SQLITE_LOCKED"):
            return Status.TIMEOUT
        return Status.UNAVAILABLE

    def audit(self, episode_id: str, seed: int) -> list[TraceEntry]:
        """All attempts for this grant and rollout, in reservation order."""
        self.evidence._scope()
        if (episode_id, seed) != (self._episode, self._seed):
            return []
        rows = self._db.execute("""
            SELECT query,ids,strategy,status,recorded FROM calls WHERE hunt=? ORDER BY seq
        """, (self._hunt,))
        trace = [TraceEntry(query, tuple(json.loads(ids)), strategy, status, recorded)
                 for query, ids, strategy, status, recorded in rows]
        self.evidence._scope()
        return trace

    def iter_queries(self, episode_id: str, seed: int) -> list[TraceEntry]:
        """Refuse scoring when redaction makes trace-grep coverage unknowable."""
        trace = self.audit(episode_id, seed)
        if any(entry.query == "<invalid>" for entry in trace):
            # PR #40 has no 'unverified' state. A placeholder must not become a
            # successful leakage check. Full arguments never enter either log.
            raise UnverifiedTraceError("trace-grep unverified: rejected arguments were redacted")
        return [entry for entry in trace if entry.strategy != "search"]
