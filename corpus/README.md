# TTP-sequence regression corpus (issue [#13](https://github.com/Darth-218/LBATH/issues/13) / R-08)

Ground truth for tactic-level evaluation: authored attack sequences with TTP
labels, split assignments, and provenance, plus the tooling that turns a
scenario into the two halves a run needs — a hunter-visible evidence seed and a
hidden ground-truth file.

**Status.** 8 scenarios (5 `dev`, 3 `holdout`) exist, the manifest and coverage
report are generated and checked, and a `dev` scenario scores end-to-end through
the SCORECARD-v1 evaluator. Not here: real telemetry, hunter runs, experiment
registry (#28), and split/seed freezing (#29).

## Why it is synthetic

No real telemetry, tenant, host, account, or credential was used, copied, or
derived. Every scenario is authored from the published MITRE ATT&CK technique
descriptions, and every file says so in `provenance`, with
`contains_real_telemetry: false` enforced by the schema. The license is
`CC-BY-4.0`.

`AGENTS.md` forbids committing real traces or restricted datasets, so a
synthetic corpus is the only corpus this repository may hold. The realism
fallback for real telemetry is R-25 ([#31](https://github.com/Darth-218/LBATH/issues/31)),
not this directory.

## Acceptance criteria, one by one

| Criterion (issue #13) | Where it is met |
| --- | --- |
| TTP-sequence labels | `steps[]` per scenario: ATT&CK tactic, technique id and name, and the GT event ids of each step. `corpus/schema.json` enforces the shapes. |
| Cross-platform scenarios | `platforms` and per-event `platform`/`source`: Windows (event log, Sysmon), Linux (auditd), cloud control-plane (CloudTrail), network (Zeek). `S-07` and `S-08` span two families. |
| Hold-out tenants and time windows | `split` per scenario plus generated `splits` in `corpus/manifest.json`. `build.py` fails if a hold-out tenant or window touches `dev`. |
| Credential Access and Initial Access explicitly included | Both tactics appear in both splits (`corpus/reports/coverage.md`). 8 Credential Access steps and 7 Initial Access steps across 8 scenarios. |
| Provenance for every scenario | `provenance` is required by the schema: author, date, method, ATT&CK references, license, and `contains_real_telemetry: false`. |
| Dataset manifest with source, license, hash, provenance, split | `corpus/manifest.json`, generated: per-scenario content hash, split membership, tenants, windows, provenance source, license, and a manifest digest. |
| Paper tactic-coverage analysis | `corpus/reports/coverage.md` is generated from the manifest, so the paper table traces to the corpus instead of being hand-copied. |
| Leakage checks in the reproducibility appendix | [Leakage checks](#leakage-checks) below, and the seed/hidden split that `materialize.py` enforces. |

## Layout

```text
corpus/
  schema.json                 scenario schema (labels, provenance, events)
  scenarios/*.json            one authored scenario per file, stem == scenario_id
  manifest.json               generated: hashes, splits, coverage, digest
  reports/coverage.md         generated: split, tactic, platform, scenario tables
  model.py                    loaders, digests, checks, coverage renderer
  build.py                    write or check the generated files
  materialize.py              scenario -> (seed.json, hidden/<episode-id>.json)
  tests/test_corpus.py        9 tests, including an end-to-end SCORECARD-v1 run
```

## Splits and hold-out policy

- `dev` is `split-dev-v1`: tenants `TEN-101`–`TEN-105`, March–April 2026.
- `holdout` is `split-holdout-v1`: tenants `TEN-201`–`TEN-203`, August–September 2026.
- Rules `build.py` enforces: every scenario has exactly one split; hold-out
  tenants never appear in `dev`; no `dev` time window overlaps a hold-out time
  window.
- Freezing these exact scenario-to-split assignments and the rollout seeds is
  [#29](https://github.com/Darth-218/LBATH/issues/29). Nothing in this folder
  freezes propagation: change a scenario and regenerate, but do not reassign a
  scenario between splits after results exist.

## Materializing a run

```bash
python corpus/materialize.py S-01-windows-phishing-to-lsass --out /tmp/run
```

writes:

- `/tmp/run/seed.json` — the only hunter-visible product: `dataset` ref
  (including `manifest_sha256` and `holdout_split_id`), `episode_id`, supported
  suites, platforms, and bundle-shaped `evidence` items with per-record
  `sha256`.
- `/tmp/run/hidden/<episode-id>.json` — the hidden ground truth, in exactly the
  shape `evaluation/lbath_eval/bundle.py` loads.

`materialize.py` validates every evidence item against
`evaluation/run_bundle.schema.json`, refuses to write a GT event with no record
in the seed, and never writes a label into the seed. [#14](https://github.com/Darth-218/LBATH/issues/14)'s
harness only has to add hunter outputs, budget, costs, and leakage attestations
to `seed.json`; it does not need to know this folder's layout.

## Leakage checks

The reproducibility appendix should report these four checks, in this language:

1. **Seed carries no labels.** `seed.json` contains no `tactic`, `technique`,
   `role`, `steps`, `step_id`, or `malicious` key, and no bare `split`
   classification — only the `holdout_split_id`, which names the split without
   naming the answer. `tests/test_corpus.py` walks the whole seed for these keys.
2. **Ground truth is a separate path.** Hidden files are written under
   `hidden/`, which is the directory `#14` passes to the evaluator after the run;
   the hunter receives only `seed.json`. `evaluation/hidden/*` is git-ignored, so
   hidden material is never committed.
3. **Hold-out isolation.** Hold-out tenants and time windows are disjoint from
   `dev` (enforced by `build.py`, tested by
   `test_holdout_tenants_and_windows_are_disjoint_from_dev`), so a `dev`-tuned
   hunter has never seen a hold-out tenant or window.
4. **Retrieval text is answer-free.** `trace-grep` (the evaluator's own check)
   scans retrieval query text for ground-truth identifiers; the corpus's
   regression test proves a scored run passes all four checks, so the corpus
   itself does not encode the answer in the text a hunter quotes.

Also, the paper and thesis must cite the ATT&CK techniques by their published
ids, and must never cite a `todo-` placeholder from `research/`.

## Relation to #8 and #12

- **#12 (multi-rollout evaluator)** supplies the input contract this corpus
  targets: `evaluation/run_bundle.schema.json` and
  `evaluation/lbath_eval/bundle.py`. The end-to-end test in this folder scores
  a materialized scenario with that evaluator, so a shape change in #12 breaks
  this test rather than drifting silently.
- **#8 (normalized telemetry schema)** fixes the *field names* inside a
  platform family. Scenarios do not name fields: an event records only its
  `source` family (`windows-event-log`, `sysmon`, `auditd`, `cloudtrail`,
  `zeek`) and a plain-language summary. The adapter layer that #8 defines maps a
  family to fields, so this corpus can be authored without waiting for #8.

## Commands

```bash
# regenerate the manifest and coverage report, then check they are current
python corpus/build.py
python corpus/build.py --check

# the corpus tests (9), including a real SCORECARD-v1 run
python -m unittest discover -s corpus/tests -t corpus

# materialize one scenario
python corpus/materialize.py S-07-windows-link-to-linux-private-key --out /tmp/run
```

`research/` is untouched, so `research/scripts/validate.py` and
`render.py --check` do not apply to this change.
