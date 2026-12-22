"""Run E023 against the actual adapters, evidence store and both retrieval modes."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import platform
import random
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from time import perf_counter

from telemetry.normalize import UTC, Source, encode, event_window, utc_text
from telemetry.retrieval import pin_context, retriever
from telemetry.store import Store
from telemetry.tools import HuntSession, Search, Status

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "telemetry/tests/fixtures/sources.jsonl"
EXPERIMENT = "E023-telemetry-transfer"
SEED = 23
K = 4
REFERENCE = datetime(2026, 4, 1, 12, tzinfo=UTC)
SOURCES = (
    (".ds-wazuh-endpoint-000001", "opensearch", "process.start"),
    ("wazuh-audit-000001", "opensearch", "auth.login_failed"),
    ("lab-cloudtrail", "cloudtrail", "cloud.api_read"),
    ("lab-zeek-conn", "zeek", "network.flow"),
)
MODES = ("active-query-first", "fixed-rag")


@dataclass(frozen=True)
class Split:
    name: str
    tenant: str
    day: int
    background: int
    weights: tuple[int, int, int, int]


SPLITS = (
    Split("reference", "lab-a", 0, 64, (1, 1, 1, 1)),
    Split("held-tenant", "lab-b", 0, 2048, (1, 1, 1, 7)),
    Split("held-time", "lab-a", 7, 2048, (5, 3, 1, 1)),
    Split("held-both", "lab-c", 14, 16384, (1, 1, 1, 7)),
)


def event_bytes(template, source, native, at, variant):
    record = json.loads(template)
    if source.adapter == "opensearch":
        record["_id"] = native
        data = record["_source"]["data"]
        if "win" in data:
            data["win"]["system"].update(systemTime=utc_text(at), eventID=("1", "3", "5")[variant])
        else:
            clock = f"audit({at.timestamp():.6f}:813)"
            if variant == 2:
                data["audit"] = {"id": "813", "type": "SYSCALL", "execve": {"a0": "example"}}
                full_log = f'type=SYSCALL msg={clock}: syscall=59 type=EXECVE msg={clock}: argc=1 a0="example"'
            else:
                result = ("failed", "success")[variant]
                data["audit"] = {"id": "813", "type": "USER_AUTH", "res": result}
                full_log = f"type=USER_AUTH msg={clock}: msg='op=PAM:authentication res={result}'"
            record["_source"].update(full_log=full_log, timestamp=utc_text(at))
    elif source.adapter == "cloudtrail":
        record.update(eventID=native, eventTime=utc_text(at), readOnly=variant != 1)
        if variant == 1:
            record["eventName"] = "UpdateRole"
    else:
        record.update(uid=native, ts=at.timestamp())
    return encode(record)


def load_split(store, split, seed):
    rng = random.Random(seed)
    templates = FIXTURES.read_bytes().splitlines()
    start = REFERENCE + timedelta(days=split.day)
    sources = [Source(split.tenant, "inc-replay", index, adapter, "lab-collector")
               for index, adapter, _ in SOURCES]
    counts = [0] * len(sources)

    def ingest(family, instant, variant):
        native = f"{rng.getrandbits(96):024x}"
        source = sources[family]
        counts[family] += 1
        return store.ingest(source, native, event_bytes(templates[family], source, native, instant, variant))

    for _ in range(split.background):
        family = rng.choices(range(len(sources)), split.weights)[0]
        instant = start + timedelta(milliseconds=rng.randrange(600_000))
        ingest(family, instant, rng.randrange(3))
    queries = []
    answer_key = []
    for family, second in enumerate((120, 240, 360, 599)):
        cue = start + timedelta(seconds=second)
        answer_key.append(ingest(family, cue + timedelta(milliseconds=rng.randrange(-500, 500)), 0))
        queries.append(Search(*event_window(cue, duration_seconds=1), SOURCES[family][2], K))
    return start, queries, answer_key, counts


def run_split(store, split, seed):
    timer = perf_counter()
    start, queries, answer_key, counts = load_split(store, split, seed)
    ingest_seconds = perf_counter() - timer
    ctx = {"org_id": split.tenant, "incident_id": "inc-replay", "user_id": "lab-reader",
           "role": "analyst", "data_scope": [index for index, _, _ in SOURCES]}
    reader = store.reader(ctx, lambda: {"operation": "evidence.read", "context": ctx}).snapshot()
    # Prepare fixed context once, without using the cue list or scorer's handles.
    setup_timer = perf_counter()
    fixed = pin_context(reader, Search(start, start + timedelta(minutes=10), limit=K))
    fixed_setup_seconds = perf_counter() - setup_timer
    metrics, observations, timings = [], [], {}
    for mode in MODES:
        session = HuntSession(reader, f"{split.name}/{mode}", split.name, seed, max_calls=len(queries))
        strategy = retriever(mode, session, fixed)
        timer = perf_counter()
        results = [strategy.retrieve(query) for query in queries]
        timings[mode] = perf_counter() - timer
        trace = session.iter_queries(split.name, seed)
        # Only the offline scorer receives the key. Score the right handle for each cue.
        matched = returned = errors = 0
        for query, expected, result, entry in zip(queries, answer_key, results, trace, strict=True):
            ids = [item.record_id for item in result.observations]
            if tuple(ids) != entry.result_ids or result.status.value != entry.status:
                raise RuntimeError("audit does not match released observations")
            hit = expected in ids
            matched += hit
            returned += len(ids)
            errors += result.status != Status.OK
            observations.append({"split": split.name, "strategy": mode, "query": query.parameters(),
                                 "status": entry.status, "result_ids": ids, "expected_id": expected, "hit": hit})
        metrics.append({"split": split.name, "strategy": mode, "background": split.background,
                        "calls": len(trace), "matched": matched, "expected": len(queries),
                        "returned": returned, "errors": errors})
    timing = {"split": split.name, "events_by_family": dict(zip(("sysmon", "auditd", "cloudtrail", "zeek"), counts)),
              "ingest_seconds": ingest_seconds, "fixed_setup_seconds": fixed_setup_seconds, "retrieval_seconds": timings}
    return metrics, observations, timing


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def report(rows, selection):
    lines = ["# E023 — Retrieval transfer and realism decision", "",
             "**Deployment: no-go.** Only synthetic telemetry was replayed. There is no approved real-tenant "
             "sample, observed production volume target, or integrated hunter/authority run in this experiment.", "",
             "| Split | Benign background | Strategy | Calls | Matched / expected | Matched / returned | Errors |",
             "| --- | ---: | --- | ---: | ---: | ---: | ---: |"]
    for row in rows:
        lines.append("| {split} | {background} | {strategy} | {calls} | {matched}/{expected} | "
                     "{matched}/{returned} | {errors} |".format(**row))
    lines.extend(["", f"**Next lab configuration:** `{selection}`, chosen on the reference row only. "
                  "Fixed-RAG remains available as the comparator. A match is one requested test record "
                  "recovered for its cue. The denominator for precision counts repeated context once per "
                  "delivery. This measures evidence selection, not attack detection or analyst accuracy.", "",
                  "The held-out rows vary tenant, time, source mix and noise together. They show the observed "
                  "transfer under those conditions; they do not isolate a causal effect of any one change. "
                  "The four fixture scenarios can be used for a read-only demo. The real-data row is "
                  "**not measured**: authorize provenance, tenant/time splits, retention and redaction, then "
                  "rerun with the evaluator and authority controls before revisiting deployment.", ""])
    return "\n".join(lines)


def run(output: Path):
    output.mkdir(parents=True, exist_ok=False)
    store = Store(":memory:")
    metrics, observations, timings = [], [], []
    try:
        for i, split in enumerate(SPLITS):
            rows, calls, timing = run_split(store, split, SEED + i)
            metrics.extend(rows)
            observations.extend(calls)
            timings.append(timing)
    finally:
        store.close()
    reference = {row["strategy"]: row["matched"] for row in metrics if row["split"] == "reference"}
    selection = MODES[0] if reference[MODES[0]] > reference[MODES[1]] else MODES[1]
    write_json(output / f"{EXPERIMENT}.json", {"experiment": EXPERIMENT, "lab_selection": selection,
                                               "deployment": "no-go", "metrics": metrics})
    with (output / f"{EXPERIMENT}.csv").open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=metrics[0], lineterminator="\n")
        writer.writeheader()
        writer.writerows(metrics)
    (output / f"{EXPERIMENT}.md").write_text(report(metrics, selection), encoding="utf-8")
    (output / "observations.jsonl").write_bytes(b"".join(encode(item) + b"\n" for item in observations))
    inputs = [FIXTURES, Path(__file__), ROOT / "experiments" / EXPERIMENT / "README.md",
              ROOT / "telemetry/normalized.schema.json", *sorted((ROOT / "telemetry").glob("*.py")),
              ROOT / "artifacts/evidence-contract-v1/evidence_export.py",
              ROOT / "artifacts/evidence-contract-v1/contract.schema.json"]
    outputs = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(output.iterdir())}
    write_json(output / "manifest.json", {
        "experiment": EXPERIMENT, "generator_version": 2, "base_seed": SEED,
        "split_seeds": [SEED + i for i in range(len(SPLITS))], "splits": [asdict(s) for s in SPLITS],
        "model": None, "prompts": [], "usd": 0, "data": "synthetic", "sqlite": sqlite3.sqlite_version,
        "python": platform.python_version(), "database": ":memory:", "timings": timings,
        "inputs_sha256": {str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in inputs},
        "outputs_sha256": outputs,
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new run directory")
    run(parser.parse_args().output)
