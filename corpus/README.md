# TTP-sequence regression corpus (issue [#13](https://github.com/Darth-218/LBATH/issues/13) / R-08)

Ground truth for tactic-level evaluation: authored attack sequences with TTP
labels, split assignments, and provenance, plus the tooling that turns a
scenario into the two halves a run needs — a hunter-visible evidence seed and a
hidden ground-truth file.

**Status.** 8 scenarios (5 `dev`, 3 `holdout`) exist, the manifest and coverage
report are generated and checked, a `dev` scenario scores end-to-end through the
SCORECARD-v1 evaluator, and `.github/workflows/corpus.yml` runs
`corpus/build.py --check` plus the corpus and evaluator suites on every change to
`corpus/**` or `evaluation/**` (the same gate locally: `bash scripts/check.sh
corpus`, which `all` includes). Not here: real telemetry, hunter runs, experiment
registry (#28), and split/seed freezing (#29).

**Access model.** The hunter receives `seed.json` and nothing else: no
repository access, no network access to this repository. That is why the seed
must be free of labels *and* of pointers that resolve to them (a scenario id, a
dataset digest that looks up the committed manifest). If a hunter ever gets repo
access, `seed.json` alone stops being a sufficient boundary.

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
  tests/test_corpus.py        20 tests, including an end-to-end SCORECARD-v1 run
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

- `/tmp/run/seed.json` — the only hunter-visible product: an opaque
  `episode_id` (`ep-<16 hex>` of the scenario content digest), the suites and
  platforms it can be hunted under, and bundle-shaped `evidence` items
  (`record_id`, `event_id`, `platform`, `source`, `host`, `timestamp`,
  `summary`, per-record `sha256`). No labels, no `scenario_id`, no `dataset` ref,
  and no scenario event ids: the scenario files name events `m1`, `c1`, `b1`,
  which encode the role, so the seed and ground truth use opaque
  `rec-<16 hex>` ids derived only from hunter-visible fields.
- `/tmp/run/hidden/<episode-id>.json` — the hidden ground truth, in exactly the
  shape `evaluation/lbath_eval/bundle.py` loads, with event references in the
  same opaque record ids.

`materialize.py` validates every evidence item against
`evaluation/run_bundle.schema.json`, refuses to write a GT event with no record
in the seed, and refuses to write either half if a label appears in a seed key
(`tool_schema_attestation`) or in a seed value (`seed_label_leaks`). It also
refuses to write hidden ground truth inside the repository unless git ignores
the directory; `hidden/` is ignored at every level, so `--out corpus` stays safe.

[#14](https://github.com/Darth-218/LBATH/issues/14)'s harness adds hunter
outputs, budget, costs, `dataset` (`model.bundle_dataset`: name, version,
`manifest_sha256`, `holdout_split_id`, `tolerance_s`) and the leakage
attestations when it assembles the run bundle. Those are evaluation-side facts:
the dataset digest resolves through the committed manifest to this scenario's
tactics and split, so neither belongs in the seed. `materialize.py` prints the
episode-to-scenario mapping to the operator; it exists nowhere the hunter can
see.

## Leakage checks

The reproducibility appendix should report five checks and say which side
produced each. Three are properties of the seed and are computed here, one is a
harness attestation, one runs inside the evaluator.

1. **Seed carries no label keys.** No `tactic`, `technique`, `role`, `steps`,
   `step_id`, `malicious`, `scenario_id`, `title`, or `split` key at any depth.
   `model.tool_schema_attestation(seed)` computes this, and `materialize()`
   refuses to write a seed that fails it.
2. **Seed carries no label values.** No seed value contains a scenario id, a
   technique id or name, a tactic, the scenario title, a split id, or a
   role-encoded event id (`m1`/`c1`/`b1`). Record ids are opaque
   `rec-<16 hex>` hashes of visible fields only, so changing an event's role
   does not change its id. `model.seed_label_leaks(seed, scenario)` computes
   the value scan; a key-only scan passes a seed that names the answer in a
   value.
3. **Hold-out isolation.** Hold-out tenants and time windows are disjoint from
   `dev`, so a dev-tuned hunter has never seen a hold-out tenant or window.
   `model.split_isolation_attestation(scenarios)` computes this from the corpus.
4. **Ground truth is a separate path, and the mapping is hidden.** Hidden files
   are written under `hidden/`, which #14 passes to the evaluator after the run
   and never to the hunter. The episode id is opaque, and the dataset ref that
   would resolve to this scenario's tactics and split is added by the harness.
5. **Mount.** Whether the ground-truth path was mounted into the hunter
   workspace is a harness fact; no corpus file can prove it. The end-to-end test
   supplies it as labelled fixture data rather than presenting it as a check,
   and the paper should attribute it to the harness.

`trace-grep` (the evaluator's own check) additionally scans retrieval query text
for ground-truth identifiers, so the corpus does not encode the answer in the
text a hunter quotes.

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

# the corpus tests (20), including a real SCORECARD-v1 run
python -m unittest discover -s corpus/tests -t corpus

# the repo gate: generated files current + the suite
bash scripts/check.sh corpus

# materialize one scenario
python corpus/materialize.py S-07-windows-link-to-linux-private-key --out /tmp/run
```

`research/` is untouched, so `research/scripts/validate.py` and
`render.py --check` do not apply to this change.
