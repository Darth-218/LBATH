# Hidden ground truth

Ground truth for scored runs lives here, one file per episode:

```
evaluation/hidden/<dataset>/<episode-id>.json
```

The evaluator reads it **after** a run ends, from a path passed on the command
line. The hunter never receives this directory, and no bundle may contain it
(`evaluation/run_bundle.schema.json` has no ground-truth field).

File shape:

```json
{
  "episode_id": "e-01",
  "malicious_event_ids": ["m1", "m2"],
  "steps": [
    {
      "step_id": "s1",
      "tactic": "Initial Access",
      "event_ids": ["m1"],
      "context_event_ids": ["ctx1"]
    }
  ]
}
```

- `event_ids` must be a subset of `malicious_event_ids`.
- `context_event_ids` are non-malicious events that still localize the step and
  earn `0.50` partial credit (paper/method.md §4).
- Host and timestamp are **not** stored here: they are resolved from the run
  bundle's frozen evidence snapshot, so the metadata used to score a hunter is
  the same metadata the hunter was shown.

Real ground truth is not committed. `evaluation/hidden/*` is git-ignored except
this README; the test fixtures under `evaluation/tests/fixtures/gt/` are
synthetic and safe to commit.
