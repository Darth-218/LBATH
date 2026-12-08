# E123 — Real-telemetry transfer pilot (#23)

**Registered before the run. Status: awaiting data-owner approval and a
measured production workload.** [E023](../E023-telemetry-transfer/README.md)
is the synthetic reference. Its four cues per split do not constitute
independent tenant-level replications.

**Question.** At a site’s observed benign event rate, how often does a scoped
read-only retriever return the independently adjudicated evidence for an
analyst cue? Compare a ten-second active search filtered by the cue's code
with the four newest records in each episode's ten-minute interval, pinned
before the first cue as in E023. This comparison does not measure attack
detection or compare general-purpose RAG systems.

1. **Admission.** Before opening pilot evidence, the data owner and evaluator
   owner must sign off on permitted sources, tenant/time scope, redaction,
   storage, retention/deletion, and allowed aggregate outputs. Freeze the
   evaluator and authority versions, dataset digest, and an approved aggregate
   load profile: events/sec per source in one-minute buckets, median, p95,
   peak, source mix, and burst duration. Register target ranges and acceptable
   ingest lag, retrieval latency and error rates **before scoring**. Without
   these inputs the pilot is not run; do not substitute a synthetic rate.
2. **Episodes.** Use at least two held-out tenants and two disjoint windows per
   tenant, with a different incident in each episode. No incident, overlapping
   window, or derived copy may occur in both reference and pilot data. Freeze
   the episode list, cue times/types, independently adjudicated relevant
   handles and their inclusion rules before running either strategy. Keep
   the key in restricted scorer storage. Repeating a seed is not another
   independent incident.
3. **Paired replay.** Replay the approved arrivals at their observed pacing
   into a file-backed store. Record offered and accepted rates, queue/ingest
   lag and failures; report achieved versus agreed median and burst targets.
   For each episode, give both strategies the same completed evidence
   checkpoint, scope, cue list and budget (one call and up to four results
   per cue). Freeze fixed context before the first cue. Use deterministic
   retrieval, no model calls and no response actions.
4. **Score and report.** Verify trace coverage and custody first. For each
   episode and mode report matched/expected, matched/returned, call count,
   status counts and median/p95 latency; show paired differences by episode
   as well as aggregate counts. Publish only approved aggregates. Compare
   pilot results with E023 in separate rows, identifying the change in domain
   and load. Misses, denied calls and dropped events stay in the report.
5. **Decision.** Missing approval, insufficient independent episodes, an
   unverified trace, a scope failure or a missed agreed workload/SLO keeps
   the decision **no-go**. A completed read-only pilot is external-validity
   evidence; deployment still requires the integrated evaluator (#12),
   authority controls (#22) and human review. Record amendments as dated
   protocol revisions before the affected run, not edits to frozen results.
