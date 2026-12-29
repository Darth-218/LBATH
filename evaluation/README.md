# Evaluator — design and interfaces (issue [#12](https://github.com/Darth-218/LBATH/issues/12) / R-07)

The evaluator turns one frozen run into one `SCORECARD-v1` scorecard. It is the
thing that makes C1–C4 in [`paper/method.md`](../paper/method.md) measurable, and
the thing every paper table in `results/` is generated from.

**Status.** The scoring core, deterministic Suite O/A fixture runner, and
results/figures exporter are implemented and tested. `.github/workflows/evaluator.yml`
runs the suite on every change to `evaluation/**`; `python3 evaluation/suite_fixture.py --check`
catches drift in the committed fixture outputs. Live model runs and paper
figures still depend on the run harness and model track (#14, #58, #59); see
[§8](#8-what-is-deliberately-not-here) and [§9](#9-fixture-runs-and-results).

## 1. Why a frozen bundle instead of a live harness

`paper/method.md` §7 requires ground truth to be unreachable from the hunter.
The cleanest way to enforce that is structural, not procedural:

- the hunter writes a **run bundle** containing what it saw and what it
  submitted, and nothing else;
- **hidden ground truth** is a separate directory the hunter never receives;
- the evaluator reads both after the run ends and emits the scorecard.

This also decouples the work. #12 depends on #10 (evidence store) and #11
(retrieval interface) in the roadmap, but every scoring rule can be built and
tested against a recorded bundle today. The dependencies become "produce this
file", not "be merged first".

```
        #10 evidence store            #11 retrieval trace
                 |                             |
        freeze_evidence()            freeze_retrieval()
                 |                             |
                 +---------- run bundle -------+     (evaluation/run_bundle.schema.json)
                                   |
   evaluation/hidden/<dataset>/    |
   one <episode-id>.json per episode
                 |                 |
                 +-----> evaluator <------ SCORECARD-v1
                                   |
                          results/<experiment-id>.json   (#28)
```

## 2. Module map

| Module | Responsibility |
| --- | --- |
| `lbath_eval/contract.py` | Frozen constants copied from `paper/method.md` (ladder, K, cost matrix, bars). One place to diff against the contract. |
| `lbath_eval/bundle.py` | The input boundary: schema validation, cross-checks, dataclasses. Refuses to score an incoherent bundle. |
| `lbath_eval/interfaces.py` | `Protocol`s for #10 and #11, plus the adapters that freeze them into a bundle, plus in-memory fakes. |
| `lbath_eval/credit.py` | The partial-credit ladder and the one-to-one assignment that applies it. Includes the Hungarian solver (no numeric dependency). |
| `lbath_eval/metrics.py` | Per-rollout values: graded/strict recall, step coverage, evidence quality, cost, regret, diagnostics, per-tactic breakdown. |
| `lbath_eval/aggregate.py` | Rollout mean, macro-average over episodes, percentile bootstrap, bar evaluation. |
| `lbath_eval/leakage.py` | The two checks that can be computed from a bundle, plus collection of the two the harness must attest. |
| `lbath_eval/scorecard.py` | Assembles the document and validates it against `artifacts/scorecard-v1/scorecard.schema.json`. Nothing else may emit a scorecard. |
| `lbath_eval/__main__.py` | `python -m lbath_eval <bundle> --ground-truth <dir>` — the command #14 will wrap. |
| `suite_fixture.py` | Deterministic, no-model Suite O/A fixtures over the committed corpus; writes committed results and checks drift. |
| `export_scorecard.py` | Downstream JSON/CSV/Markdown/SVG exporter for a validated scorecard; no scoring or model calls. |

Deliberate non-features of the scoring core: no model calls, no filesystem
discovery of datasets, no network, no plotting. A scorecard is a pure function
of (bundle, ground truth, contract constants). The fixture runner and exporter
are separate downstream utilities.

## 2a. Fixture runner and results exporter

`suite_fixture.py` materializes each corpus scenario with the contract from
`corpus/materialize.py`, builds a frozen bundle, keeps hidden ground truth in a
temporary directory outside the repository, scores it, and exports:

- `results/<experiment-id>.json` — `experiment` id, fixture metadata, and the
  nested validated SCORECARD-v1 document;
- `results/<experiment-id>.csv` — one row per episode and rollout;
- `results/<experiment-id>.md` — provenance, leakage, macro, per-tactic, and
  per-episode tables;
- `results/figures/<experiment-id>-per-tactic.svg` — deterministic per-tactic
  recall bars.

Four fixture runs cover both suites and both splits (`E901`–`E904`). They use a
deterministic smoke rule, no model calls, no prompts, and no traces. Their
numbers are fixtures for testing the pipeline and are **not** paper measurements
or evidence for C1–C4. Each run is registered with status `fixture` in
`experiments/registry.yaml`.

## 3. Interface required from #10 (incident-scoped evidence store)

The evaluator needs exactly two capabilities from the store, neither of which is
a query language:

| Member | Signature | Semantics | Why the evaluator needs it |
| --- | --- | --- | --- |
| `iter_records` | `(incident_id: str) -> Sequence[EvidenceRecordView]` | Every record the hunter could cite in this incident, including raw, normalized, and summary forms. | The frozen snapshot is what resolves `record_id` → `(event_id, host, timestamp)`. Credit depends on host and time, so the evaluator must not take those from the hunter's own flag text. |
| `chain_of_custody` | `(incident_id: str) -> Sequence[dict]` | Append-only entries: which record was written, when, from which source. | Not scored. Exported into the run's artifacts so a reviewer can check that the evidence scored is the evidence collected (#10's own acceptance criterion). |

`EvidenceRecordView` is the record shape the evaluator consumes:

| Field | Type | Meaning |
| --- | --- | --- |
| `record_id` | `str` | Stable citation handle. Findings and flags reference this, never free text. |
| `event_id` | `str` | The underlying telemetry event. Several records can share one event (raw/normalized/summary), so `record_id ≠ event_id`. |
| `host` | `str \| None` | Used by the `0.50` "same host within Δt" rule. |
| `timestamp` | `datetime \| None` | Must be timezone-aware; `freeze_evidence` rejects naive timestamps. |
| `sha256` | `str` | Integrity of the record as frozen. |

What #10 does **not** need to provide: a search API, mutation, confidence
scores, or a narrative layer. Scoring never queries the store; it reads the
snapshot.

## 4. Interface required from #11 (retrieval)

| Member | Signature | Semantics | Why the evaluator needs it |
| --- | --- | --- | --- |
| `iter_queries` | `(episode_id: str, seed: int) -> Sequence[RetrievalQueryView]` | Queries issued by one rollout, in order. | The `trace-grep` leakage check searches query text for ground-truth identifiers; `retrieval.queries` is reported as a diagnostic and lets cost be read at equal query budget. |

`RetrievalQueryView` carries `query: str`, `result_ids: Sequence[str]`,
`strategy: str`. `result_ids` are record ids, so retrieval provenance joins the
same keys as evidence citations.

What #11 does **not** need to provide to the evaluator: the retrieval policy,
the embedding model, or sanitization behaviour. Those are #11's own business and
are ablated in #30. The only hard requirement from the evaluator's side is that
a query's **text** is traced — a trace of counts alone cannot be leakage-checked.

Both interfaces are `runtime_checkable` `Protocol`s, so #10 and #11 can land with
their own class hierarchies and be adapted without importing this package.

## 5. Ground-truth separation, enforced in code

| Rule (method §7) | Where it is enforced |
| --- | --- |
| GT is not in anything the hunter reads | `run_bundle.schema.json` has no GT field and `additionalProperties: false`; GT is a required, separate CLI argument. |
| GT loads only after the run | `load_ground_truth` is a separate call; the bundle has no loader that touches it. |
| GT events must be resolvable | `load_ground_truth` raises if a GT event has no record in the frozen snapshot, because its host/time could not then be scored. |
| Leakage checks run per episode | `leakage.collect_checks`; results land in `audit.leakage_checks`. |
| A failed check invalidates the run | `passed` is false and the failing check is named in `failed_bars`; there is no path that reports a passing scorecard with a failed check. |

## 6. Interpretation decisions

These are places where the frozen contract leaves a choice. Each is implemented
one way, tests pin it, and each is a candidate for a wording clarification in
`paper/method.md` (a clarification would **not** need a version bump unless it
changes a number).

1. **Credit is assigned by maximum-weight matching, not greedily.** "Each GT
   event is credited once, by its highest-credit flag" plus "a flag may be
   credited to at most one GT event" is a bipartite matching problem. Greedy
   assignment gives different answers on ties and on contested events. The
   solver is checked against brute-force optima on random 1×1–4×4 matrices.
   Flags are collapsed to distinct events before matching: two copies of one
   flag, or a raw and a normalized record of the same event, are one
   observation. Otherwise a duplicate could be matched to a second GT event
   that shares its host and time, buying `0.50` for something never localized.
2. **A `0.25` award is attached to a specific GT event.** The ladder says "the
   flag's tactic equals the tactic of *some* GT step". To keep step attribution
   well defined, the pairing is restricted to GT events whose step has that
   tactic, and the award covers that step.
3. **A context event only credits its own step, and never falls through.** Read
   literally, "lies in the event set of a GT attack step" could be applied to
   any GT event; that would let one context flag earn `0.50` against every
   event in the episode. It is restricted to events of the steps that own the
   context event — and if the pair is not one of those, the ladder stops: it
   does not continue into the same-host window or the tactic rule, which would
   hand `0.50`/`0.25` to a step the context event does not localize.
4. **Per-tactic entries carry two different quantities.** `recall` is graded
   event recall for the tactic (the quantity the §8 bar is applied to, pooled
   over episode-rollouts). `steps_total` / `steps_covered` are (step × rollout)
   coverage opportunities, so both stay integers as the schema requires and the
   ratio stays meaningful as coverage.
5. **`precision_at_budget` is a recall diagnostic, not a precision value.** The
   scorecard field keeps its frozen name, but the value is the graded recall
   achievable within the top `B = 50` distinct flags ranked by the confidence
   the hunter reported (a flag without confidence sorts at `0.0`, which is
   conservative). Do not compare it with `precision`. `precision`, `f1`,
   `flags_per_episode`, and the budget ranking all use the same deduplicated
   flag list as credit assignment, so repeating a flag cannot inflate them.
   `flagged_events` in the episode payload is the one exception: the schema
   defines it as the raw count before deduplication.
6. **An unresolvable citation is a bundle error, not a soft zero.** A flag or
   finding that cites a `record_id` absent from the snapshot aborts scoring with
   the episode, seed, and id named. Silently scoring it would hide an evidence
   integrity failure, which is exactly what #10 exists to prevent.
7. **Missed-malicious in regret counts exact detections only.** Graded credit
   is a measurement of localization, not an action; it must not erase a miss
   from the loss. `benign_acted_on` counts actions whose target event is not in
   GT.
8. **A one-episode run has a degenerate interval.** The bootstrap returns
   `mean == ci95_low == ci95_high`, so no bar passes on a single episode. That is
   the honest reading, and it is why gate B needs a corpus (#13). It is enforced,
   not assumed: `failed_bars` takes the episode count and records
   `fewer than two episodes` as a failed bar, so a one-episode run cannot report
   `passed` no matter how high its point estimate is.
9. **Bars live in `contract.py` and are provisional.** They are the ones frozen
   in `paper/method.md` §8, pending R-20 (#26); `failed_bars` names every
   threshold that was missed, so a reviewer can see which bar moved.
10. **Evidence metadata is canonical per event, not first-seen.** Several records
    can describe one event, and a raw record may carry no host or no timestamp.
    Taking whichever record the loader saw first made credit depend on bundle
    ordering (a null record in front of a good one moved a rollout from `0.50`
    to `0.25`). The canonical record takes the first non-null host and the first
    non-null timestamp per event; two records that disagree on a non-null value
    are a bundle error, because there is then no single truth to score against.
11. **`retrieval.queries` is the trace length.** The count is reported as a
    cost diagnostic, so a count the trace cannot support is rejected rather
    than quietly reported (`queries: 99` on a one-entry trace).
12. **Unreadable inputs are `BundleError`s, and the CLI never tracebacks.** A
    missing, unreadable, or malformed ground-truth file is wrapped as a bundle
    error, and `python -m lbath_eval` catches `ScorecardError` as well, so every
    failure prints one `error:` line and exits 1.
13. **Actions are either scored or absent.** A rollout that records actions in a
    bundle with `actions_scored: false` is rejected rather than having them
    silently dropped and regret reported as `null`. When actions are scored,
    every `target_event_id` must resolve to an event in the evidence snapshot;
    an unresolvable target cannot be classified as benign or malicious, so it
    aborts scoring instead of being counted as a false positive.

## 7. Verification

```bash
# Unit/end-to-end tests: ladder, duplicate collapsing, assignment optimality,
# aggregation, pooled per-tactic recall, diagnostics after deduplication,
# regret, leakage, bundle integrity, CLI error paths, single-episode bars,
# fixture generation, CSV/SVG export, and committed-output drift
# (CI: .github/workflows/evaluator.yml)
python -m unittest discover -s evaluation -t evaluation

# Regenerate the deterministic Suite O/A fixture results and figures.
python3 evaluation/suite_fixture.py

# Verify committed fixture outputs without modifying them.
python3 evaluation/suite_fixture.py --check

# Score the original synthetic fixture (not a measurement).
cd evaluation
python -m lbath_eval tests/fixtures/mini_bundle.json \
  --ground-truth tests/fixtures/gt --out ../results/E900-evaluator-fixture.json
```

`export_scorecard.py` can also export one scorecard directly:

```bash
python3 evaluation/export_scorecard.py scorecard.json \
  --title "Run title" --status completed --decision "decision" \
  --results-dir results --check
```

The fixture (`tests/fixtures/`) is engineered so every rule shows up once: an
exact hit, a same-host hit at the `Δt` boundary, a context event, a tactic-only
hit, a step covered by all three rollout levels, an episode where nothing is
found, and a missing evidence pointer. Its expected values are hand-computed in
`tests/test_pipeline.py`.

## 8. What is deliberately not here

| Missing piece | Owner | Consequence today |
| --- | --- | --- |
| Live run harness that writes bundles from a hunter | #14 | The contract and fixture bundle builder exist; no live model run is wired yet. |
| Real model-backed Suite O/A scorecards | #58, #59 | Fixture runs exercise the pipeline only; no model results exist. |
| Paper tables and thesis figures | #28, #32, #33 | Fixture results and per-tactic SVG export exist; paper-ready model figures do not. |
| Judge/rubric automation for `Q_sufficiency` | #17 | `sufficient` is an input boolean; the rubric that fills it is elsewhere. |
| Full-trace leakage grep (prompts, tool arguments, tool outputs) | #14 | `trace-grep` currently scans retrieval query text only, the part present in a bundle. |
| Hunter, retrieval, orchestration, authority tiers | #9, #11, #16–#22 | Out of scope for the evaluator by design. |

## 9. Fixture runs and results

The committed fixture IDs and outputs are:

| Experiment ID | Suite | Split | Episodes | Outputs |
| --- | --- | --- | ---: | --- |
| `E901-evaluator-open-dev` | open-ended | dev | 5 | JSON, CSV, MD, SVG |
| `E902-evaluator-alert-dev` | alert-seeded | dev | 5 | JSON, CSV, MD, SVG |
| `E903-evaluator-open-holdout` | open-ended | holdout | 3 | JSON, CSV, MD, SVG |
| `E904-evaluator-alert-holdout` | alert-seeded | holdout | 3 | JSON, CSV, MD, SVG |

All fixture scorecards use K=5 (seeds `101`–`105`, bootstrap seed `20261205`),
record `split-dev-v1` or `split-holdout-v1`, and are marked `fixture` in their
JSON wrapper, Markdown notice, SVG subtitle, and registry entries. Hidden ground
truth is written only to a temporary directory outside the repository during
generation and is never placed in a bundle.

## 10. Open questions for review

1. Decision 4 above (two quantities in one per-tactic entry) is the least clean
   part of the mapping to `SCORECARD-v1`. If a cleaner shape is wanted, the
   schema is the place to change it, before #13 fills it with data.
2. `0.25` credit currently also covers the step for the tactic-completeness bar,
   which is generous. An alternative is to let `0.25` count toward recall but
   not toward coverage. That is a metric change, so it needs a decision now, not
   after the first table.
3. The bar check treats evidence quality and per-tactic recall with the same
   lower-bound rule as recall, but only the recall bar in §8 explicitly says
   "CI lower bound". Worth one sentence in the contract.
