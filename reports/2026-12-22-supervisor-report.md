# LBATH Progress Report

**Date:** 22 December 2026

**Prepared for:** Supervisor progress discussion

**Repository baseline:** `origin/main` at `8f7468c`

**Project:** LLM-Based Agentic Threat Hunting (LBATH)

## 1. Executive Summary

LBATH is a graduation project with three linked deliverables: a conference paper, a thesis, and an applied LLM-based agentic threat-hunting system. The work is organised around five research questions (RQ1–RQ5), a frozen evaluation contract, and four evidence gates (A–D).

The project has completed the core protocol and telemetry/evidence foundation and is now finishing the measurement and reproducibility layer. Phase 0 and Phase 1 contracts are largely implemented and merged. Phase 2 has a working evaluator, a synthetic TTP regression corpus with frozen hold-out splits, and reproduction/leakage tooling. The main remaining work before capability experiments is to close the authority policy, finish the experiment registry and fallback documentation, and complete the remaining evaluator/reproducibility acceptance criteria.

### Current status at a glance

| Area | Status | Main outstanding issue |
| --- | --- | --- |
| Phase 0 contracts | Mostly complete | Authority policy is in PR #42 with changes requested; paper scope (#26) and related work (#27) are not started |
| Phase 1 telemetry/evidence | Complete | No open foundation blockers; follow-up fixes #52 merged |
| Phase 2 measurement | In progress | Evaluator core merged but #12 remains open; due to only partial delivery see below |
| TTP corpus | Complete | Issue #13 closed by PR #43 |
| Reproducibility | Mostly complete | Issue #14 remains open pending real hunter bundles/prompts/traces and registry linkage |
| Experiment registry/fallback | In review | PR #50 is conflicting with `main` and has three blockers |
| Gate A | Not yet met | #6 authority policy, #26 paper scope, #27 related work open |
| Gate B | Close, not met | #12, #14, #28, #29 still open |
| Phases 3–6 | Not started | Hunter loop, hypothesis generation, orchestration, robustness, realism pilot |
| Paper/thesis | Early | Method/evidence contract exist; conference/thesis drafts not started |
| Applied system | Not started | Issue #34 blocked by upstream work |

There are currently **3 open pull requests** (#42, #50, #51) and **25 open issues**. The immediate bottleneck is review/merge throughput and dependency discipline, not missing core infrastructure.

### Decisions requested in this discussion

1. Accept synthetic-core evidence with RQ5 reported as “not measured” if approved real telemetry is unavailable.
2. Decide whether authority-policy stage windows must be pinned with `const` in `AUTHORITY-v1`, or whether the paper should describe them as validated policy values.
3. Decide whether partial #28/#29 work (PR #50) may merge while #12, #14, #26 remain open, or whether the dependency gate must be enforced.
4. Confirm the priority order for the next phase: close Gates A/B, start the hunter baseline (#15–#17), or push paper scope/related work (#26/#27) in parallel.

---

## 2. Project Scope and Evidence Framework

### 2.1 Deliverables

- **Conference paper:** submission-ready paper derived from frozen experiment IDs and generated result tables.
- **Thesis:** expanded version covering background, related work, method, experiments, applied system, and limitations.
- **Applied system:** runnable prototype with telemetry adapters, evidence store, authority controls, approval gate, audit trail, and pilot boundaries.

### 2.2 Research questions

| ID | Question | Primary evidence issues |
| --- | --- | --- |
| RQ1 | Does evidence-scoped memory with provenance improve finding quality and trust? | #7, #10, #17 |
| RQ2 | Does ATT&CK-guided hypothesis generation beat unguided ReAct on tactic coverage? | #13, #16 |
| RQ3 | Does role-separated orchestration beat a single hunter, and at what cost? | #18, #20, #24 |
| RQ4 | Do sanitized boundaries and authority tiers resist injection without blocking hunts? | #19, #21, #22 |
| RQ5 | How far do benchmark results transfer to realistic noisy telemetry? | #23, #31 |

### 2.3 Frozen contracts and gates

- **`SCORECARD-v1`** (`paper/method.md`, `artifacts/scorecard-v1/`): fixes the metric set, partial-credit policy, multi-rollout rule, and scorecard schema.
- **`EVIDENCE-v1`** (`paper/evidence-contract.md`, `artifacts/evidence-contract-v1/`): fixes citation, provenance, authorization, and model-message boundaries.
- **`AUTHORITY-v1`** (`paper/authority-policy.md`, in PR #42): proposes read-only default, monitor tier, and sandboxed/approved containment policy.
- **Gate A — Protocol locked:** needs Phase 0–1 plus R-20 and R-21 (#26/#27).
- **Gate B — Baseline usable:** needs evaluator, TTP corpus, reproducibility, manifests, splits, and seeds before capability claims.
- **Gate C — Results frozen:** needs Phase 4–5 plus R-24 ablations and authority evidence.
- **Gate D — Graduation artifact:** needs realism fallback, thesis, and applied-system package.

---

## 3. Progress by Workstream

### 3.1 Governance, tooling, and project process

Completed and merged:

- Branching policy and PR workflow (`BRANCHING.md`, `AGENTS.md`, `REVIEWING.md`).
- PR template and docs link checker.
- Validation wrapper `scripts/check.sh`.
- Structured review workflow with blocker/non-blocking severity and explicit human merge ownership.

Current limitations:

- Some CI checks are still not wired into workflows; the new `experiments` check in PR #50 has no CI job yet.
- Dependency order is not consistently enforced: #51 contains unrelated #15 hunter work while #12 is open, and PR #50 asks to merge #28/#29 while dependencies remain open.

### 3.2 Phase 0 — decisions and contracts

Completed:

- **#5 / R-00 evaluation contract and scorecard:** merged via PR #39; `paper/method.md`, scorecard schema, example, and tests.
- **#7 / R-02 evidence, memory, and security-context contract:** merged via PR #45; `paper/evidence-contract.md`, schema, export helper, and tests.

In progress:

- **#6 / R-01 action authority policy:** PR #42 (`feat/authority-policy`) is complete except for one blocking prose/schema mismatch. CI on the PR runs `authority-policy`, `corpus`, and `links` checks.
- **#26 / R-20 thesis and paper scope:** open, not started.
- **#27 / R-21 BibTeX and related-work matrix:** open, not started.

Gate A implication: technical contracts are nearly ready, but Gate A cannot be declared locked until #42 merges and the paper-scope/related-work deliverables are in place.

### 3.3 Phase 1 — telemetry and evidence foundation

Completed and merged:

- **#8 / R-03 normalized cross-platform telemetry schema.**
- **#9 / R-04 typed read-only security tool interface.**
- **#10 / R-05 incident-scoped evidence store with provenance.**
- **#11 / R-06 retrieval behind a testable interface.**
- PR #45 integrated telemetry, evidence store, retrieval, and the E023 realism replay.
- PR #52 added review follow-ups: restricted hunter tools and explicit raw-inspection audit/authority checks.

Notable implemented properties:

- Four synthetic source adapters (Wazuh/OpenSearch Windows Sysmon, Linux auditd, CloudTrail, Zeek).
- SQLite evidence store with custody records, quarantine, raw-inspection grants, and audit rows.
- Read-only search/retrieval boundary; hunter-facing objects expose only bounded calls.
- E023 synthetic replay and E123 real-telemetry pilot protocol.
- E023 results are frozen as a completed synthetic experiment with a no-go deployment decision.

### 3.4 Phase 2 — measurement, corpus, reproducibility, registry

#### Evaluator (#12 / R-07)

The scoring core is implemented and tested in `evaluation/`:

- `SCORECARD-v1` scoring, partial credit, multi-rollout aggregation, leakage checks, and scorecard validation.
- 46 unit/end-to-end tests; `.github/workflows/evaluator.yml` runs them.
- PR #40 merged the core; PR #53 fixed review notes and added evaluator CI.

Issue #12 remains open because the full acceptance package still needs the run-harness output path, results/figures, and integration with the real hunter. The evaluation README states the scoring core is implemented; remaining work depends on the hunter/corpus/reproducibility integration.

#### TTP-sequence regression corpus (#13 / R-08)

Completed and merged via PR #43:

- 8 authored synthetic scenarios: 5 `dev`, 3 `holdout`.
- Hold-out split `split-holdout-v1`: tenants `TEN-201`–`TEN-203`, August–September 2026.
- Generated manifest and coverage report; scenario provenance and license checks.
- Leakage checks: label-key scan, label-value scan, split isolation, hidden-ground-truth separation, mount attestation.
- 20 tests including an end-to-end `SCORECARD-v1` run.
- Issue #13 closed.

#### Reproducibility (#14 / R-09)

Partially complete via PR #41 and PR #54:

- Manifest schema, verifier, leakage-audit tool, and fixture manifest `E900-evaluator-fixture`.
- 34 reproduction tests; `.github/workflows/reproduce.yml` runs the fixture verifier and tests.
- Clean-checkout reproduction command documented in `reproduce/README.md`.
- Follow-ups created:
  - **#55:** reproduce workflow does not trigger on `artifacts/scorecard-v1/**` changes; unassigned.
  - **#56:** recorded fixture Python version (3.12.10) does not match current `shell.nix` Python (3.13); assigned to Omar.

Issue #14 remains open because real hunter prompts/traces are not produced yet and the experiment registry is not merged.

#### Experiment registry and realism fallback (#28/#29)

PR #50 (`feat/registry-and-realism`) is in review with `REQUEST_CHANGES`:

- Adds `experiments/registry.yaml`, schema, validator, and `scripts/check.sh experiments`.
- Registers E023 as completed, E123 as registered, E001–E005 as planned.
- Adds `paper/realism-fallback.md` describing synthetic-core primacy and RQ5 fallback.
- Creates `results/figures/`.

Current blockers:

1. PR #50 is conflicting with current `main` because it is based on `67184e5`, while `main` is at `8f7468c` and includes newer `scripts/check.sh` modes.
2. `experiments/README.md` claims every manifest experiment ID must exist in the registry, but `reproduce/manifests/evaluator-fixture.yaml` uses unregistered `E900-evaluator-fixture`; the validator does not scan manifests.
3. The schema allows completed entries with `config: null`, `command: null`, empty artifacts, and no structured prompt/seed/model/trace provenance.

Gate B implication: the corpus and scoring machinery are ready, but #12/#14 acceptance and #28/#29 completion prevent Gate B from being declared fully met.

### 3.5 Phases 3–6 — hunter, orchestration, robustness, realism

Not started/merged yet:

- Phase 3: #15 bounded retry/fallback/audit, #16 ATT&CK-guided hypothesis generation, #17 evidence citations/L3 gate.
- Phase 4: #18 single-hunter baseline, #19 sanitized message bus, #20 coordinator/specialists.
- Phase 5: #21 injection/poisoning probes, #22 authority enforcement.
- Phase 6: #23 production-realism pilot, #24 cost/latency/specialization gate.

Important dependency note: issue #15 depends on #12, which is still open. A hunter skeleton commit for #15 is currently mixed into PR #51 and should be split out.

### 3.6 Paper, thesis, and applied system

- Paper/method and evidence-contract documents exist.
- PR #50 adds lab-realistic fallback documentation if merged.
- No conference paper draft, thesis chapters, BibTeX, or related-work matrix are complete yet (#26/#27/#32/#33 open).
- Applied-system release package (#34) is not started; it is blocked by hunter/orchestration/authority/realism work.

---

## 4. Current Evidence and Results

### 4.1 E023 synthetic realism rehearsal

E023 is the only completed experiment. It is synthetic-only and evaluates retrieval strategy selection, not attack detection.

| Split | Strategy | Matched / expected | Matched / returned | Errors |
| --- | --- | ---: | ---: | ---: |
| Reference | active-query-first | 4/4 | 4/4 | 0 |
| Reference | fixed-RAG | 1/4 | 1/16 | 0 |
| Held-tenant | active-query-first | 4/4 | 4/15 | 0 |
| Held-tenant | fixed-RAG | 0/4 | 0/16 | 0 |
| Held-time | active-query-first | 4/4 | 4/15 | 0 |
| Held-time | fixed-RAG | 0/4 | 0/16 | 0 |
| Held-both | active-query-first | 2/4 | 2/16 | 0 |
| Held-both | fixed-RAG | 0/4 | 0/16 | 0 |

Conclusion recorded in `results/E023-telemetry-transfer.md`: deployment is **no-go** without approved real telemetry, a measured production workload, and integrated hunter/authority gates. Real-data transfer is **not measured**, not zero.

### 4.2 Corpus and evaluator evidence

- 8 TTP scenarios with explicit ATT&CK tactic labels and provenance.
- 5 dev / 3 holdout scenarios; hold-out tenants/windows are disjoint from dev.
- Manifest digest, coverage report, materialization into hunter seed vs hidden ground truth.
- 46 evaluator tests and 20 corpus tests pass in CI.
- Leakage controls cover seed label keys/values, split isolation, hidden GT path separation, and evaluator trace-grep checks.

### 4.3 Reproduction and CI

Current CI workflows on `main`: `docs`, `research`, `corpus`, `evaluator`, `scorecard`, `m2-telemetry`, `reproduce`.

Local validation commands defined in `scripts/check.sh`:

```sh
bash scripts/check.sh docs
bash scripts/check.sh research
bash scripts/check.sh scorecard
bash scripts/check.sh corpus
bash scripts/check.sh all
```

Reproduction fixture:

```sh
python -B reproduce/verify.py reproduce/manifests/evaluator-fixture.yaml
python -B -m unittest discover -s reproduce/tests -t reproduce
```

Known gap: `scripts/check.sh experiments` is added by PR #50 but is not yet in CI.

### 4.4 Limitations and negative results

- No approved real telemetry; RQ5 real-data transfer is exploratory and currently “not measured”.
- No model/API experiments, billable calls, or full experiment sweeps have been run.
- E023 covers synthetic retrieval/evidence-selection behavior, not attack detection or analyst performance.
- Authority policy has not yet been merged; enforcement (#22) and probes (#21) are future work.
- Experiment registry provenance enforcement is incomplete until PR #50 is fixed.

---

## 5. Open PRs and Issue Status

### 5.1 Open pull requests

| PR | Branch | Author | Head | Review state | Blocker/status |
| --- | --- | --- | --- | --- | --- |
| #42 | `feat/authority-policy` | ahmedmaboud | `ab1a89b` | `CHANGES_REQUESTED` | Paper says stage-window values are `const`-pinned; schema/validator do not pin them. CI: `authority-policy`, `corpus`, `links` pass. |
| #50 | `feat/registry-and-realism` | OmarHesham2356 | `afa337d` | `CHANGES_REQUESTED` | Conflicting with `main`; manifest-ID invariant broken; provenance not enforced; no experiments CI; dependency decision (Q1) open. |
| #51 | `fix/issue-1-clean` | jannahashraf | `56810ae` | `CHANGES_REQUESTED` | Unrelated #15 `hunter/**` commit mixed into issue #1 PR; PR body/traceability incomplete; validator tests not wired into check/CI. |

### 5.2 Recent merged milestones

- **#39** — evaluation contract and scorecard schema (#5).
- **#40** — multi-rollout evaluator and run-bundle input contract (#12 partial).
- **#41** — reproduction manifests and publication leakage gates (#14 partial).
- **#45** — telemetry/evidence store/retrieval/realism replay (#8–#11).
- **#43** — TTP-sequence regression corpus with hold-out splits (#13 closed).
- **#52** — telemetry tool restriction and raw-read audit follow-ups (#46–#49 closed).
- **#53** — evaluator fixes and CI gate.
- **#54** — reproduce fixture re-record and reproduce CI gate.

Process/research milestones: #25, #35–#38 (roadmap, branching/review workflow, PR template, validation tooling).

### 5.3 Open issues by owner

| Owner | Open issues |
| --- | --- |
| Darth-218 (M5) | #26, #27, #31, #32, #33, #34 |
| OmarHesham2356 (M1) | #12, #14, #28, #29, #56 |
| ahmedmaboud (M4) | #6, #19, #20, #21, #22, #30 |
| jannahashraf (M3) | #1, #15, #16, #17, #18, #24 |
| lBebol (M2) | #23 |
| Unassigned | #55 |

### 5.4 Follow-up issues from recent reviews

- **#56** — align recorded Python series with `shell.nix` for evaluator fixture (#54/Refs #14), assigned to Omar.
- **#55** — trigger reproduce workflow on scorecard artifact changes (#54/Refs #14), currently unassigned.

---

## 6. Risks and Blockers

| Risk | Impact | Current mitigation / next action |
| --- | --- | --- |
| Gate A incomplete (#42, #26, #27) | Method freeze cannot be declared; paper work blocked | Resolve #42 B1/N1; start #26/#27 |
| PR #50 conflict/contract gaps | Registry/fallback cannot merge; Gate B delayed | Rebase #50, add manifest validation and provenance checks, add CI/tests |
| Dependency-order violations | Work may be built on unstable/unfinished contracts | Decide policy for #50/#28/#29; split #15 work from #51 |
| No real telemetry | RQ5 cannot be empirically measured; production claims limited | Use synthetic-core fallback; document RQ5 “not measured”; decide partner-data path |
| Paper/thesis not started | Schedule risk for graduation deliverables | Prioritise #26/#27 after Gate A/B or in parallel with owner |
| Experiments validation not in CI | Registry/result regressions can slip through | Add experiments workflow after #50 rebase |
| Reproducibility environment drift (#56) | Fixture verification may fail across environments | Resolve Python version mismatch or align Nix shell |
| Unassigned follow-up #55 | Reproduce CI gap persists | Assign owner (maintainer action) |

---

## 7. Decisions Requested from Supervisor

1. **Real-telemetry scope:** If approved partner telemetry is not available in the project window, do we proceed with synthetic-core evidence, explicitly reporting RQ5 as “not measured” and withholding production-readiness claims?
2. **Authority policy semantics:** Should `AUTHORITY-v1` pin stage-window numbers with `const` in the schema, or should the paper describe them as validated policy values rather than frozen constants?
3. **Dependency policy:** Should partial #28/#29 work in PR #50 be allowed to merge before #12, #14, and #26 close, or should the repository enforce the documented dependency order?
4. **Priority order:** For the next phase, should the team focus on closing Gates A/B, starting the single-hunter baseline/hypothesis pipeline (#15–#17), or drafting paper scope/related work (#26/#27) first?
5. **Registry provenance standard:** What minimum fields must every completed experiment record (prompts, config, seeds, model versions, traces, result paths), and should the registry validator gate CI?
6. **Timeline:** Confirm target dates for Gate A, Gate B, first paper draft, and thesis draft so the team can sequence the remaining owner work.

---

## 8. Proposed Next Milestones

### Immediate (next 1–2 weeks)

- Omar/M1: rebase PR #50 on current `main`, resolve conflict, fix B1–B3, add manifest/provenance validation and negative tests; address #56.
- Ahmed/M4: fix PR #42 B1 and N1; re-request review.
- Jannah/M3: split #15 hunter work out of PR #51, restore issue #1 scope, fill PR body, wire validator tests into check/CI.
- Maintainer/M5: assign #55; decide dependency/merge policy for #50.

### Short term (2–4 weeks)

- Close Gates A and B: merge #42, #50, #51 after fixes; complete #12/#14 acceptance deliverables.
- Start Phase 3: #15 bounded retry/fallback/audit, then #16 hypothesis generation and #17 evidence citations/L3 gate.
- Start paper track: #26 thesis/paper scope, #27 references and related-work matrix.
- Add `experiments` and remaining validation checks to CI; resolve #55/#56.

### Medium term (4–8 weeks)

- #18 single-hunter baseline and #19/#20 orchestration work.
- #21/#22 robustness and authority enforcement.
- #23 realistic pilot decision/protocol execution if data is available; otherwise freeze synthetic-core fallback.
- #32 conference paper draft, then #33 thesis expansion, then #34 applied-system package.

---

## 9. Appendices

### A. Repository reference map

- Evaluation protocol: [`paper/method.md`](../paper/method.md)
- Evidence contract: [`paper/evidence-contract.md`](../paper/evidence-contract.md)
- Telemetry/evidence foundation: [`telemetry/README.md`](../telemetry/README.md)
- TTP corpus: [`corpus/README.md`](../corpus/README.md)
- Evaluator: [`evaluation/README.md`](../evaluation/README.md)
- Reproduction tooling: [`reproduce/README.md`](../reproduce/README.md)
- E023 results: [`results/E023-telemetry-transfer.md`](../results/E023-telemetry-transfer.md)
- E023 artifacts: [`artifacts/E023-telemetry-transfer/`](../artifacts/E023-telemetry-transfer/)
- Roadmap and dependencies: [`ROADMAP.md`](../ROADMAP.md)
- Review workflow: `REVIEWING.md` (review-guide workstream, not yet on `main`)

### B. Key validation commands

```sh
bash scripts/check.sh docs
bash scripts/check.sh research
bash scripts/check.sh scorecard
bash scripts/check.sh corpus
bash scripts/check.sh all

python -m unittest discover -s evaluation -t evaluation
python -m unittest discover -s corpus/tests -t corpus
python -B -m unittest discover -s reproduce/tests -t reproduce
python -B reproduce/verify.py reproduce/manifests/evaluator-fixture.yaml
```

### C. Known gaps to track

- `experiments` validation is not yet in a CI workflow (PR #50).
- PR #50 must validate `reproduce/manifests/*.yaml` experiment IDs against the registry.
- Completed experiment entries need enforced provenance fields, not only path existence.
- #55 workflow path filter and #56 Python version alignment remain open.
- No real telemetry, no LLM/API experiment runs, and no paper/thesis drafts yet.

---

*Report compiled from the current repository state, `ROADMAP.md`, merged PR history, open PR reviews, open issue metadata, and existing result/artifact files. No claims or metrics in this report were invented; all numbers are taken from repository documents or reported validation outputs.*
