from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict, dataclass, field
from typing import Any

from telemetry.normalize import encode
from telemetry.store import now


@dataclass
class HuntState:
    hunt_id: str
    episode_id: str
    seed: int
    evidence_cutoff: int
    plan_version: int = 0
    step: int = 0
    status: str = "planning"  # planning|acting|observing|validating|replanning|done|abstained|failed
    remaining_actions: list[dict[str, Any]] = field(default_factory=list)
    completed: list[dict[str, Any]] = field(default_factory=list)
    budgets_used: dict[str, int] = field(default_factory=lambda: {
        "tool_calls": 0, "model_calls": 0, "critic_calls": 0, "reflection_calls": 0, "replans": 0, "retries": 0
    })
    last_error: dict[str, Any] | None = None
    outcome: dict[str, Any] | None = None
    updated: str = ""

    def to_json(self) -> str:
        data = asdict(self)
        data["updated"] = now()
        return encode(data).decode()


class CheckpointStore:
    def __init__(self, db: sqlite3.Connection):
        self._db = db
        self._ensure()

    def _ensure(self) -> None:
        with self._db:
            self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS hunt_checkpoints(
                  hunt TEXT PRIMARY KEY,
                  episode TEXT NOT NULL,
                  seed INTEGER NOT NULL,
                  evidence_cutoff INTEGER NOT NULL,
                  state TEXT NOT NULL,
                  recorded TEXT NOT NULL
                )
                """
            )

    def save(self, state: HuntState) -> None:
        payload = state.to_json()
        with self._db:
            self._db.execute(
                """
                INSERT INTO hunt_checkpoints(hunt,episode,seed,evidence_cutoff,state,recorded)
                VALUES (?,?,?,?,?,?)
                ON CONFLICT(hunt) DO UPDATE SET
                  episode=excluded.episode,
                  seed=excluded.seed,
                  evidence_cutoff=excluded.evidence_cutoff,
                  state=excluded.state,
                  recorded=excluded.recorded
                """,
                (state.hunt_id, state.episode_id, state.seed, state.evidence_cutoff, payload, now()),
            )

    def load(self, hunt_id: str) -> HuntState | None:
        row = self._db.execute(
            "SELECT state FROM hunt_checkpoints WHERE hunt=?", (hunt_id,)
        ).fetchone()
        if not row:
            return None
        data = json.loads(row[0])
        return HuntState(**data)

    def resume(self, hunt_id: str, *, episode_id: str, seed: int, evidence_cutoff: int) -> HuntState | None:
        state = self.load(hunt_id)
        if state is None:
            return None
        if (state.hunt_id, state.episode_id, state.seed, state.evidence_cutoff) != (hunt_id, episode_id, seed, evidence_cutoff):
            raise ValueError("checkpoint binding mismatch")
        return state
