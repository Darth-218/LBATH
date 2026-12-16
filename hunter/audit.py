from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from telemetry.normalize import encode, utc_text
from telemetry.store import now


@dataclass(frozen=True)
class AuditEvent:
    seq: int
    hunt: str
    episode: str
    seed: int
    plan_version: int
    step: int
    event: str
    domain: str | None
    code: str | None
    retryable: bool | None
    attempt: int
    detail: dict[str, Any]
    recorded: str


class HuntAudit:
    def __init__(self, db: sqlite3.Connection):
        self._db = db
        self._ensure()

    def _ensure(self) -> None:
        with self._db:
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS hunt_events(
                  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
                  hunt        TEXT NOT NULL,
                  episode     TEXT NOT NULL,
                  seed        INTEGER NOT NULL,
                  plan_version INTEGER NOT NULL,
                  step        INTEGER NOT NULL,
                  event       TEXT NOT NULL,
                  domain      TEXT,
                  code        TEXT,
                  retryable   INTEGER,
                  attempt     INTEGER NOT NULL,
                  detail      TEXT NOT NULL,
                  recorded    TEXT NOT NULL
                )
                """
            )
            self._db.execute(
                "CREATE INDEX IF NOT EXISTS hunt_events_hunt_seq ON hunt_events(hunt, seq)"
            )

    def append(
        self,
        *,
        hunt: str,
        episode: str,
        seed: int,
        plan_version: int,
        step: int,
        event: str,
        attempt: int = 0,
        domain: str | None = None,
        code: str | None = None,
        retryable: bool | None = None,
        detail: dict[str, Any] | None = None,
    ) -> int:
        payload = detail or {}
        with self._db:
            cur = self._db.execute(
                """
                INSERT INTO hunt_events(hunt,episode,seed,plan_version,step,event,domain,code,retryable,attempt,detail,recorded)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    hunt,
                    episode,
                    seed,
                    plan_version,
                    step,
                    event,
                    domain,
                    code,
                    None if retryable is None else int(bool(retryable)),
                    attempt,
                    encode(payload).decode(),
                    now(),
                ),
            )
            return int(cur.lastrowid)

    def events(self, hunt: str) -> list[AuditEvent]:
        rows = self._db.execute(
            """
            SELECT seq,hunt,episode,seed,plan_version,step,event,domain,code,retryable,attempt,detail,recorded
            FROM hunt_events WHERE hunt=? ORDER BY seq
            """,
            (hunt,),
        ).fetchall()
        out = []
        for row in rows:
            detail = json.loads(row[11])
            retryable = None if row[9] is None else bool(row[9])
            out.append(
                AuditEvent(
                    seq=row[0], hunt=row[1], episode=row[2], seed=row[3], plan_version=row[4], step=row[5],
                    event=row[6], domain=row[7], code=row[8], retryable=retryable, attempt=row[10], detail=detail, recorded=row[12],
                )
            )
        return out

    def verify(self, hunt: str) -> list[AuditEvent]:
        events = self.events(hunt)
        expected = 1
        for ev in events:
            if ev.seq != expected:
                raise ValueError(f"audit sequence gap: expected {expected} got {ev.seq}")
            expected += 1
        return events
