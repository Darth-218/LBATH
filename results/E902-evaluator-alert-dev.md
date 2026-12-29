# E902-evaluator-alert-dev — Suite A evaluator fixture on the dev split

> **Fixture only — not a paper measurement.** Deterministic smoke outputs exercise the evaluator and exporter; no model was called.

**Status:** `fixture`

**Decision:** fixture only; not a paper result; not evidence for C1-C4

## Provenance

- **Contract:** SCORECARD-v1 (schema 1)
- **Suite:** alert-seeded
- **Dataset:** lbath-ttp-corpus v1; manifest `169fb19f0998e114e09848b6b83b0ec22ad31c179b6620235b48031f631d3998`; split `split-dev-v1`
- **Hunter:** fixture-smoke-rule; config `2e493b0bf620576df39c5c8a61d8917d41dc25722555d9b8b7293257359f3470`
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
| tool-schema | yes | 5 hunter-visible seeds expose no label fields |
| split-isolation | yes | 5 dev tenants and windows are disjoint from 3 hold-out ones |

## Macro metrics

| Metric | Mean | 95% CI low | 95% CI high |
| --- | ---: | ---: | ---: |
| Graded recall | 0.7817 | 0.6483 | 0.8667 |
| Strict recall | 0.7567 | 0.6233 | 0.8667 |
| Attack-step coverage | 0.8267 | 0.6667 | 0.9467 |
| Evidence quality | 1.0000 | 1.0000 | 1.0000 |
| Cost (USD) | 0.000000 | 0.000000 | 0.000000 |
| Regret | n/a | n/a | n/a |

**Composite score:** 0.8694

**Bars:** passed

## Per-tactic recall

| Tactic | Steps covered / total | Graded recall |
| --- | ---: | ---: |
| Collection | 3/5 | 0.6000 |
| Credential Access | 21/25 | 0.7167 |
| Discovery | 3/5 | 0.6000 |
| Execution | 5/5 | 1.0000 |
| Initial Access | 20/20 | 1.0000 |
| Lateral Movement | 5/5 | 1.0000 |
| Persistence | 5/10 | 0.5000 |

[Per-tactic recall figure](figures/E902-evaluator-alert-dev-per-tactic.svg)

## Episodes

| Episode | Rollouts | Graded recall | Strict recall | Step coverage | Quality | Cost (USD) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ep-cf8f23289ffbeda1` | 5 | 0.7750 | 0.6500 | 1.0000 | 1.0000 | 0.000000 |
| `ep-96d05a87658f3352` | 5 | 0.8667 | 0.8667 | 0.8667 | 1.0000 | 0.000000 |
| `ep-579e94381c972768` | 5 | 0.8667 | 0.8667 | 0.8667 | 1.0000 | 0.000000 |
| `ep-6d55558adc4cf13c` | 5 | 0.8667 | 0.8667 | 0.8667 | 1.0000 | 0.000000 |
| `ep-ad2abbeb4b79bd02` | 5 | 0.5333 | 0.5333 | 0.5333 | 1.0000 | 0.000000 |

Generated from the scorecard JSON. Do not hand-edit.
