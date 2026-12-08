# E023 — Retrieval under cross-platform telemetry and benign noise

**Protocol v1, synthetic external-validity rehearsal (#11, #23).** Measure
whether letting a read-only retriever select evidence for an analyst's cue
helps compared with presenting the same fixed context for every cue. The
unit is a normalized evidence handle returned for its own cue, not a model
verdict. No model, prompts, paid calls, or response actions are involved.

- Input: the [four local adapter fixtures](../../telemetry/tests/fixtures/sources.jsonl),
  generator version 1, base seed 23 (increment once per split in the order below).
  Each split has a ten-minute event-time interval, four known observation
  types, and one inserted observation per type. Ordinary background events
  can produce the same observation codes. The caller gets the cue's time
  and type, never its native ID or the scorer's answer key.
- Predeclared pairs: reference tenant/day (64 background rows, equal source
  weights); different tenant (2,048, network-heavy); same tenant one week
  later (2,048, endpoint-heavy); previously unseen tenant and later day
  (16,384, network-heavy). These are synthetic organizations and clocks.
  The last three splits are held out from strategy selection. The compared
  modes see identical, already-ingested evidence in each split.
- Active-query-first: search the 10-second window centered on the cue,
  filtered by observation code. Fixed-RAG: pin the four most recent
  observations in the full interval before the first cue. Both modes may
  return at most four handles per cue and make four retrieval calls.
- Offline measures: matched handles / four expected, matched / returned
  (per cue), errors, background volume and the mode's call count. Report
  elapsed ingest and retrieval time separately as local observations, not
  latency guarantees. Select active for the next **lab** run only if it
  recovers more reference handles; otherwise retain fixed. Report the
  unchanged decision on every held-out split, including misses.
- Deployment gate: **no-go** without approved real telemetry, a measured
  production load profile, and the integrated hunter/authority gates. A
  synthetic transfer result cannot pass that gate or establish attack recall.

Run from the repository root with the existing research requirements:

```sh
python3 -B -m experiments.telemetry_replay --output /tmp/lbath-E023
```

Use a new output directory per run. It contains a run manifest, per-cue
observations, and JSON, CSV and Markdown summaries. Compare the deterministic
metrics separately from wall-clock measurements.

The [transfer table and decision](../../results/E023-telemetry-transfer.md),
[machine-readable counts](../../results/E023-telemetry-transfer.json),
[CSV](../../results/E023-telemetry-transfer.csv), [run manifest](../../artifacts/E023-telemetry-transfer/manifest.json)
and [offline per-cue results](../../artifacts/E023-telemetry-transfer/observations.jsonl)
are the frozen reference run. The offline file contains the expected handles;
it is never a retriever input.
