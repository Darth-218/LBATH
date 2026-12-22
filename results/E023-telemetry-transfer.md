# E023 — Retrieval transfer and realism decision

**Deployment: no-go.** Only synthetic telemetry was replayed. There is no approved real-tenant sample, observed production volume target, or integrated hunter/authority run in this experiment.

| Split | Benign background | Strategy | Calls | Matched / expected | Matched / returned | Errors |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| reference | 64 | active-query-first | 4 | 4/4 | 4/4 | 0 |
| reference | 64 | fixed-rag | 4 | 1/4 | 1/16 | 0 |
| held-tenant | 2048 | active-query-first | 4 | 4/4 | 4/15 | 0 |
| held-tenant | 2048 | fixed-rag | 4 | 0/4 | 0/16 | 0 |
| held-time | 2048 | active-query-first | 4 | 4/4 | 4/15 | 0 |
| held-time | 2048 | fixed-rag | 4 | 0/4 | 0/16 | 0 |
| held-both | 16384 | active-query-first | 4 | 2/4 | 2/16 | 0 |
| held-both | 16384 | fixed-rag | 4 | 0/4 | 0/16 | 0 |

**Next lab configuration:** `active-query-first`, chosen on the reference row only. Fixed-RAG remains available as the comparator. A match is one requested test record recovered for its cue. The denominator for precision counts repeated context once per delivery. This measures evidence selection, not attack detection or analyst accuracy.

The held-out rows vary tenant, time, source mix and noise together. They show the observed transfer under those conditions; they do not isolate a causal effect of any one change. The four fixture scenarios can be used for a read-only demo. The real-data row is **not measured**: authorize provenance, tenant/time splits, retention and redaction, then rerun with the evaluator and authority controls before revisiting deployment.
