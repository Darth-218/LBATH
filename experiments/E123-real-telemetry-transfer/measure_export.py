"""Measure E123's actual evidence handoff; run as a module for a file-backed synthetic check."""

import json
from copy import copy
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from lbath_eval.interfaces import freeze_evidence

from telemetry.store import Reader, Store


class _CountSelects:
    """Count the Reader's SQL without replacing the connection or its audit hooks."""

    def __init__(self, db):
        self.db = db
        self.selects = 0

    def execute(self, statement, parameters=()):
        if statement.lstrip().upper().startswith("SELECT"):
            self.selects += 1
        return self.db.execute(statement, parameters)


def measure_export(view: Reader, incident_id: str) -> tuple[list[dict], dict]:
    """Measure the evaluator on the supplied file-backed checkpoint and current grant."""
    if not view._db.execute("PRAGMA database_list").fetchone()["file"]:
        raise ValueError("E123 export measurement requires a file-backed store")
    sql = _CountSelects(view._db)
    lookups = 0

    def current_grant():
        nonlocal lookups
        lookups += 1
        return view._grant()

    measured = copy(view)  # Same checkpoint, principal and live authority.
    measured._db = sql
    measured._grant = current_grant
    start = perf_counter()
    rows = freeze_evidence(measured, incident_id)
    elapsed = perf_counter() - start
    return rows, {
        "records": len(rows), "seconds": elapsed, "sql_selects": sql.selects, "grant_lookups": lookups,
        "records_with_host_and_time": sum(row["host"] is not None and row["timestamp"] is not None for row in rows),
    }


if __name__ == "__main__":
    from experiments.telemetry_replay import SEED, SOURCES, SPLITS, load_split

    with TemporaryDirectory() as directory:
        store = Store(Path(directory) / "synthetic.db")
        try:
            split = SPLITS[0]
            _, _, _, counts = load_split(store, split, SEED)
            ctx = {"org_id": split.tenant, "incident_id": "inc-replay", "user_id": "lab-reader",
                   "role": "analyst", "data_scope": [source[0] for source in SOURCES]}
            view = store.reader(ctx, lambda: {"operation": "evidence.read", "context": ctx}).snapshot()
            _, metrics = measure_export(view, ctx["incident_id"])
            print(json.dumps({"data": "synthetic", "events": sum(counts), **metrics}, sort_keys=True))
        finally:
            store.close()
