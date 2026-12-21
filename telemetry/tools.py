"""The only hunt-facing tool is a bounded search; SQL and writers stay on the host."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from enum import Enum

from .normalize import ID, OBSERVATIONS, UTC, encode, utc_text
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
    CLOSED = "dispatch_closed"


@dataclass(frozen=True)
class Result:
    status: Status
    observations: tuple[Observation, ...] = ()
    truncated: bool = False

    def model_message(self) -> dict:
        if self.status != Status.OK:
            raise ValueError(f"cannot project an unsuccessful tool result: {self.status.value}")
        return {"kind": "tool_result", "observations": [asdict(item) for item in self.observations]}


@dataclass(frozen=True)
class TraceEntry:
    query: str
    result_ids: tuple[str, ...]
    strategy: str
    status: str
    recorded: str


class UnverifiedTraceError(ValueError):
    """This rollout does not have a complete, checkable dispatch trace."""


@dataclass(frozen=True, slots=True)
class ReadTools:
    """The hunter receives only this single-argument search capability."""

    search: Callable[[Search], Result]


class HuntSession:
    """Trusted host state for one worker: checkpoint, dispatch budget and audit."""

    def __init__(self, reader: Reader, hunt_id: str, episode_id: str, seed: int, max_calls: int = MAX_CALLS):
        """The harness binds the hunt identity and budget; neither is a tool argument."""
        if not ID.is_valid(hunt_id) or not ID.is_valid(episode_id) or type(seed) is not int:
            raise ValueError("invalid hunt binding")
        if type(max_calls) is not int or not 1 <= max_calls <= MAX_CALLS:
            raise ValueError("invalid hunt budget")
        self._db = reader._db
        self._hunt, self._episode, self._seed = hunt_id, episode_id, seed
        self._cap = max_calls
        self._worker = None
        self._dispatched = 0
        scope = reader._scope()
        binding = encode({"context": reader._request | {"data_scope": scope}, "episode": episode_id,
                          "seed": seed, "max_calls": max_calls})
        with self._db:
            self._db.execute("""
                INSERT INTO hunts(id,binding,evidence_cutoff,trace_state)
                VALUES (?,?,COALESCE(?,(SELECT COALESCE(MAX(ingest_seq),0) FROM records)),'open')
                ON CONFLICT(id) DO NOTHING
            """, (hunt_id, binding, reader._cutoff))
            old_binding, cutoff, state = self._db.execute(
                "SELECT binding,evidence_cutoff,trace_state FROM hunts WHERE id=?", (hunt_id,)
            ).fetchone()
            if old_binding != binding:
                raise PermissionError("hunt binding mismatch")
            if cutoff is None:
                raise ValueError("legacy hunt has no recorded evidence checkpoint")
            self.evidence = reader._at_checkpoint(cutoff)
            if state == "open":
                # Enrol before accepting calls. A crash leaves an unfinished receipt,
                # including when the first call could not write its audit row.
                self._worker = self._db.execute("INSERT INTO dispatchers(hunt) VALUES (?)", (hunt_id,)).lastrowid

    def _bind_fixed_context(self, ids: tuple[str, ...] | None) -> tuple[str, ...]:
        if ids is not None and (not isinstance(ids, tuple) or len(ids) > MAX_RESULTS
                                or any(type(item) is not str for item in ids) or len(set(ids)) != len(ids)):
            raise ValueError("invalid fixed context")
        self.evidence._scope()
        with self._db:
            self._db.execute("BEGIN IMMEDIATE")
            saved = self._db.execute("SELECT fixed_ids FROM hunts WHERE id=?", (self._hunt,)).fetchone()[0]
            if saved is not None:
                pinned = tuple(json.loads(saved))
                if ids is not None and ids != pinned:
                    raise ValueError("fixed context differs from the registered order")
            else:
                if self._worker is None or self._db.execute(
                    "SELECT 1 FROM calls WHERE hunt=? LIMIT 1", (self._hunt,)
                ).fetchone():
                    raise ValueError("register fixed context before the first call")
                pinned = ids or ()
                self._db.execute("UPDATE hunts SET fixed_ids=? WHERE id=?", (encode(pinned), self._hunt))
            self.evidence.observations(pinned)
        return pinned

    def _reserve(self, strategy: str, query: str):
        with self._db:
            charged = self._db.execute("UPDATE hunts SET used=used+1 WHERE id=? AND used<?",
                                       (self._hunt, self._cap)).rowcount
            seq = self._db.execute("""
                INSERT INTO calls(hunt,dispatcher,dispatch_no,strategy,query,status,recorded)
                VALUES (?,?,?,?,?,'interrupted',?)
            """, (self._hunt, self._worker, self._dispatched, strategy, query, now())).lastrowid
        return seq, charged

    @property
    def tools(self) -> ReadTools:
        return ReadTools(self._bounded_search("search"))

    def _bounded_search(self, strategy: str, fixed_ids: tuple[str, ...] | None = None) -> Callable[[Search], Result]:
        # Bind policy at setup, outside the arguments the hunter can supply.
        def search(query: Search) -> Result:
            return self._call(query, strategy, fixed_ids)

        return search

    def _call(self, query: Search, strategy: str, fixed_ids: tuple[str, ...] | None = None) -> Result:
        if self._worker is None:
            return Result(Status.CLOSED)
        self._dispatched += 1  # Includes denied, over-budget and failed reservations.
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
                        code = None if strategy == "time-window-only" else params["code"]
                        ids = self.evidence._search_ids(params["start"], params["end"], code, limit + 1)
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
                completed = self._db.execute("""
                    UPDATE calls SET status=?, ids=? WHERE seq=? AND dispatcher=? AND status='interrupted'
                """, (result.status.value, json.dumps(ids), seq, self._worker))
                if completed.rowcount != 1:
                    raise sqlite3.IntegrityError("missing audit reservation")
            return result
        except (sqlite3.Error, OSError) as error:
            # Never deliver evidence if reservation or durable audit is unavailable.
            return Result(self._backend_status(error))

    @staticmethod
    def _backend_status(error) -> Status:
        if isinstance(error, TimeoutError) or getattr(error, "sqlite_errorname", "") in ("SQLITE_BUSY", "SQLITE_LOCKED"):
            return Status.TIMEOUT
        return Status.UNAVAILABLE

    def _check_rollout(self, episode_id: str, seed: int):
        self.evidence._scope()
        if type(seed) is not int or (episode_id, seed) != (self._episode, self._seed):
            raise UnverifiedTraceError("unverified trace: rollout binding mismatch")

    def audit(self, episode_id: str, seed: int) -> list[TraceEntry]:
        """Reserved attempts for this grant and rollout, in order. Not a completeness check."""
        self._check_rollout(episode_id, seed)
        rows = self._db.execute("""
            SELECT query,ids,strategy,status,recorded FROM calls WHERE hunt=? ORDER BY seq
        """, (self._hunt,))
        trace = [TraceEntry(query, tuple(json.loads(ids)), strategy, status, recorded)
                 for query, ids, strategy, status, recorded in rows]
        self.evidence._scope()
        return trace

    def finish_worker(self):
        """Close this dispatcher's independent count. Other workers cannot close it."""
        if self._worker is not None:
            with self._db:
                closed = self._db.execute("""
                    UPDATE dispatchers SET dispatched=? WHERE id=? AND hunt=? AND dispatched IS NULL
                """, (self._dispatched, self._worker, self._hunt))
                if closed.rowcount != 1:
                    raise UnverifiedTraceError("unverified trace: missing worker receipt")
            self._worker = None

    def iter_queries(self, episode_id: str, seed: int) -> list[TraceEntry]:
        """Seal only a fully reconciled rollout; use audit() for a live diagnostic."""
        try:
            self._check_rollout(episode_id, seed)
            self.finish_worker()
            with self._db:
                # No worker can enrol between reconciliation and sealing.
                self._db.execute("BEGIN IMMEDIATE")
                state = self._db.execute("SELECT trace_state FROM hunts WHERE id=?", (self._hunt,)).fetchone()[0]
                if state not in ("open", "sealed"):
                    raise UnverifiedTraceError("unverified trace: no dispatch receipts for this hunt")
                receipts = self._db.execute("""
                    SELECT d.dispatched, COUNT(c.dispatch_no), COALESCE(MAX(c.dispatch_no),0) FROM dispatchers d
                    LEFT JOIN calls c ON c.dispatcher=d.id AND c.hunt=d.hunt WHERE d.hunt=? GROUP BY d.id
                """, (self._hunt,)).fetchall()
                trace = self.audit(episode_id, seed)
                # Positive, unique ordinals with count == maximum cover every attempt from one to the final count.
                if not receipts or not all(dispatched == recorded == last for dispatched, recorded, last in receipts):
                    raise UnverifiedTraceError("unverified trace: missing audit entry or unfinished worker")
                if sum(recorded for _, recorded, _ in receipts) != len(trace):
                    raise UnverifiedTraceError("unverified trace: call without a worker receipt")
                if any(entry.status == "interrupted" for entry in trace):
                    raise UnverifiedTraceError("unverified trace: unfinished audit entry")
                if any(entry.query == "<invalid>" for entry in trace):
                    raise UnverifiedTraceError("trace-grep unverified: rejected arguments were redacted")
                if state == "open":
                    self._db.execute("UPDATE hunts SET trace_state='sealed' WHERE id=?", (self._hunt,))
        except PermissionError:
            raise
        except (sqlite3.Error, OSError) as error:
            raise UnverifiedTraceError("unverified trace: audit unavailable") from error
        return [entry for entry in trace if entry.strategy != "search"]
