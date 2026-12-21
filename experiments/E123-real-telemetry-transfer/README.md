# E123 — Real-telemetry transfer pilot (#23)

**Registered before the run. Status: awaiting data-owner approval and a
measured production workload.** [E023](../E023-telemetry-transfer/README.md)
is the synthetic reference. Its four cues per split do not constitute
independent tenant-level replications.

**Question.** At a site’s observed benign event rate, how often does a scoped
read-only retriever return the independently adjudicated evidence for an
analyst cue? Compare a ten-second active search filtered by the cue's code,
the same search with the time window alone, and the four newest records in
each episode's ten-minute interval pinned before the first cue as in E023.
The time-only comparison measures the added value of the code for retrospective
evidence selection. It does not measure attack detection or compare
general-purpose RAG systems.

**Protocol amendment, 2026-12-08 (before pilot data or results):** add the
time-only comparator, no-answer cues, an explicit usefulness decision and
file-backed evidence-export measurements.

1. **Admission.** Before opening pilot evidence, the data owner and evaluator
   owner must sign off on permitted sources, tenant/time scope, redaction,
   storage, retention/deletion, and allowed aggregate outputs. Freeze the
   evaluator and authority versions, dataset digest, and an approved aggregate
   load profile: events/sec per source in one-minute buckets, median, p95,
   peak, source mix, and burst duration. At admission the site analyst and
   evaluator owner must record numeric targets for minimum answerable-cue
   recall, minimum correct abstention rate on no-answer cues, and minimum
   positive paired recall gain over each comparator. Agree on acceptable
   workload, lag, retrieval latency, error rates and export limits. Missing targets block the pilot;
   a synthetic rate cannot substitute for the site's load profile.
2. **Episodes.** Use at least two held-out tenants and two disjoint windows per
   tenant, with a different incident in each episode. No incident, overlapping
   window, or derived copy may occur in both reference and pilot data. Freeze
   the episode list, cue times/types, independently adjudicated relevant
   handles and their inclusion rules before running any strategy. Include
   both answerable cues and independently adjudicated **no-answer** cues
   in every episode; predeclare their counts and selection rules and retain
   their natural positions in the interval. Do not reveal which are which. Keep
   the key in restricted scorer storage. Repeating a seed is not another
   independent incident.
3. **Paired replay.** Replay the approved arrivals at their observed pacing
   into a file-backed store. Record offered and accepted rates, queue/ingest
   lag and failures; report achieved versus agreed median and burst targets.
   For each episode, give all three strategies the same completed evidence
   checkpoint, scope, cue list and budget (one call and up to four results
   per cue). Use a separate hunt per mode. Persist fixed context before the
   first cue. Both searches use the same ten-second window, newest-first
   ordering, tie-breaker and limit; only `time-window-only` omits the code.
   Use deterministic retrieval, no model calls and no response actions.
4. **Score and report.** Verify trace coverage and custody first. For each
   episode and mode count unique relevant handles returned per cue. Report
   matched/expected over answerable cues and matched/returned over all cues
   (zero denominator = not applicable). Report no-answer cues with nonempty
   returns / all no-answer cues. The correct abstention rate is successful
   empty returns / all no-answer cues. Use the restricted audit's status for
   each call: empty IDs alone do not prove success. Count errors separately
   and never credit them as abstentions. For the decision, average the episode
   recall and abstention rates with equal weight per incident. Subtract each
   comparator's recall from active recall **within the same episode** and
   average those paired differences. Report call/status counts and median/p95
   retrieval latency per episode and mode. On the same
   file-backed checkpoint, record rows exported, elapsed freeze time,
   evidence-store SELECTs and authority lookups for the actual evaluator export.
   Report the fraction of rows with both an authorized host token and a timestamp:
   host/time partial credit is unavailable on other rows. Keep setup and
   freeze timings separate from retrieval latency. Publish only approved
   aggregates. Compare pilot results with E023 in separate rows, identifying
   the change in domain and load. Misses, denied calls and dropped events stay in the report.
5. **Decision.** Missing approval, insufficient independent episodes, an
   unverified trace, a scope failure or a missed agreed workload/SLO keeps
   the decision **no-go**. A completed read-only pilot is external-validity
   evidence. Recommend active retrieval only if it meets all preregistered
   usefulness targets, including the paired gains. Otherwise report that
   usefulness was not established. Deployment still requires the integrated
   evaluator (#12), authority controls (#22) and human review. Record amendments
   as dated protocol revisions before the affected run, not edits to frozen results.

**Measuring export cost.** On an approved file-backed checkpoint, use
[`measure_export(session.evidence, incident_id)`](measure_export.py) in place
of `freeze_evidence`. It returns the same restricted evaluator rows plus
aggregate measurements. The timer covers the evaluator freeze with the SQL
counter enabled; it excludes opening the connection and serializing the bundle.
For a synthetic calibration only, use the [pinned evaluator](../../telemetry/README.md#retrieval-and-testing-11-23)
from the repository root:

```sh
PYTHONPATH="$eval_dir/evaluation" python3 -B -m experiments.E123-real-telemetry-transfer.measure_export
```
