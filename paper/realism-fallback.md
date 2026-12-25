# Lab-realistic fallback (issue #29, R-23)

The synthetic corpus is the **primary reproducible core** of LBATH. It is
authored in-repo, licensed `CC-BY-4.0`, carries no real telemetry, tenant,
host, account, or credential, and is the only dataset a reviewer can re-run
end to end from a clean checkout. Core paper claims are kept independent of
unavailable real telemetry (roadmap principle 5).

## When real telemetry is unavailable

While approved telemetry access does not exist, the following rules hold:

1. **Claims stay on the synthetic core.** Headline numbers come only from
   experiments registered in `experiments/registry.yaml` whose `data` is
   `synthetic` or `synthetic-fixture`. No claim may cite a real-tenant result.
2. **RQ5 transfer is reported as "not measured", never as zero.** The
   benchmark-to-realistic delta cannot be computed without a real sample, so
   the table cell reads `not measured (no approved telemetry)`, not `0`.
   Deployment stays `no-go`.
3. **Hold-out tenants and time windows remain frozen.** Even without real data,
   the holdout split (`TEN-201`..`TEN-203`) and its time windows are
   immutable; they define the disjointness contract a future pilot must satisfy.
4. **Leakage checks still run.** The scenario-level checks, the manifest
   digest, and the pre-publication leakage audit are unchanged. Synthetic data
   does not exempt a run from them.

## Moving to a lab-realistic run

A lab-realistic run is only admitted under the protocol in
`experiments/E123-real-telemetry-transfer/README.md`:

- data-owner and evaluator-owner sign-off on sources, tenant/time scope,
  redaction, storage, retention/deletion and allowed aggregate outputs;
- a measured production load profile (events/sec per source, median, p95,
  peak, source mix, burst duration) — a synthetic rate cannot substitute;
- frozen episode list with independently adjudicated relevant handles and
  no-answer cues, kept in restricted scorer storage;
- paired replay on a file-backed store with achieved vs. agreed workload;
- a `no-go` default until all preregistered usefulness targets are met.

Until those conditions are met, experiments remain `status: registered` in the
registry and no result file is produced for them.

## What is NOT in this fallback

This document defines the fallback policy only. Data access, ethics review and
the realistic-pilot execution are issues #31 and #23 respectively; this file
does not grant access to any data.
