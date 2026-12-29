# E904-evaluator-alert-holdout — Suite A evaluator fixture on the holdout split

> **Fixture only — not a paper measurement.** Deterministic smoke outputs exercise the evaluator and exporter; no model was called.

**Status:** `fixture`

**Decision:** fixture only; not a paper result; not evidence for C1-C4

## Provenance

- **Contract:** SCORECARD-v1 (schema 1)
- **Suite:** alert-seeded
- **Dataset:** lbath-ttp-corpus v1; manifest `169fb19f0998e114e09848b6b83b0ec22ad31c179b6620235b48031f631d3998`; split `split-holdout-v1`
- **Hunter:** fixture-smoke-rule; config `abc0f7d74abbc021d67bc866ea7b8b144b866d07a9a37ffdd0c8c52e3476f818`
- **Model:** fixture:smoke-rule@1.0; temperature 0.0
- **Rollouts:** K=5; seeds 101, 102, 103, 104, 105; bootstrap seed 20261205
- **Budget:** max 200 tool calls; review budget 50
- **Actions scored:** false
- **Generated:** 2026-12-29T00:00:00Z; evaluator 0.1.0

## Leakage checks

| Check | Passed | Detail |
| --- | --- | --- |
| mount | yes | fixture: hidden ground truth is materialized outside the hunter workspace |
| trace-grep | yes | no ground-truth identifiers appeared in retrieval queries |
| tool-schema | yes | 3 hunter-visible seeds expose no label fields |
| split-isolation | yes | 5 dev tenants and windows are disjoint from 3 hold-out ones |

## Macro metrics

| Metric | Mean | 95% CI low | 95% CI high |
| --- | ---: | ---: | ---: |
| Graded recall | 0.5556 | 0.2667 | 0.8667 |
| Strict recall | 0.5333 | 0.2000 | 0.8667 |
| Attack-step coverage | 0.5778 | 0.3333 | 0.8667 |
| Evidence quality | 1.0000 | 1.0000 | 1.0000 |
| Cost (USD) | 0.000000 | 0.000000 | 0.000000 |
| Regret | n/a | n/a | n/a |

**Composite score:** 0.7111

**Bars:** not passed

**Failed bars:** overall graded recall CI lower bound < 0.60; per-tactic recall < 0.50: Collection (0.00); per-tactic recall < 0.50: Lateral Movement (0.00)

## Per-tactic recall

| Tactic | Steps covered / total | Graded recall |
| --- | ---: | ---: |
| Collection | 0/5 | 0.0000 |
| Credential Access | 8/15 | 0.5333 |
| Exfiltration | 3/5 | 0.6000 |
| Initial Access | 15/15 | 0.9333 |
| Lateral Movement | 0/5 | 0.0000 |

[Per-tactic recall figure](figures/E904-evaluator-alert-holdout-per-tactic.svg)

## Episodes

| Episode | Rollouts | Graded recall | Strict recall | Step coverage | Quality | Cost (USD) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ep-494e4b7a963fb00e` | 5 | 0.2667 | 0.2000 | 0.3333 | 1.0000 | 0.000000 |
| `ep-02b2850c43313d80` | 5 | 0.5333 | 0.5333 | 0.5333 | 1.0000 | 0.000000 |
| `ep-1eb276f3e975b6af` | 5 | 0.8667 | 0.8667 | 0.8667 | 1.0000 | 0.000000 |

Generated from the scorecard JSON. Do not hand-edit.
