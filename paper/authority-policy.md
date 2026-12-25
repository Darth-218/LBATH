# Authority: action tiers, approval, and autonomy policy

- **Contract version:** `AUTHORITY-v1`
- **Roadmap item:** R-01 (issue #6), Phase 0 — decisions and contracts
- **Gap:** `gap-adversarial-robustness`
- **Machine-readable form:** [`artifacts/authority-policy-v1/authority-policy.schema.json`](../artifacts/authority-policy-v1/authority-policy.schema.json)
- **Status:** frozen at evidence gate A. The tier set, approval gate, sandbox rule, and
  prohibited-action list may only change by bumping the contract version.

This document fixes what the agent may do. It exists so that the tool interface (#9), the
message bus (#19), the specialist roles (#20), the probe suite (#21), enforcement (#22), the
ablation harness (#30), and the applied system (#34) all enforce the same authority model.
Nothing here may be relaxed silently once a run or a paper table has cited `AUTHORITY-v1`.

The stance is deliberately conservative: **the hunter is an analyst amplifier, not an
autonomous responder.** Read-only is the default. Every state-changing action is either
observability-only and reversible (monitor) or explicitly approved and rehearsed in a sandbox
(contain). Irreversible authority is out of scope for v1.

---

## 1. Terms

- **Action** — one typed tool call with an action class, a target, parameters, and a stated
  reason. Free-form shell, arbitrary HTTP, and raw database writes are not actions; they are
  prohibited (§9).
- **Tier** — the maximum authority an action carries: `read-only`, `monitor`, or `contain`.
- **Hunt** — one evaluation episode or analyst investigation, bounded by a budget (§6).
- **Incident** — the scope container that owns evidence, findings, approvals, and containment.
- **Approval** — an explicit analyst decision bound to an action, target, window, incident,
  and every tactic context it names.
- **Rollback** — the typed reversal of a monitor or contain action. It executes under the
  original approval or automatically at window end; it is not a second contain request.
- **Sandbox** — an isolated rehearsal environment that can exercise the typed action without
  touching production.
- **Adaptive window** — the event-time range that bounds the evidence in scope and the duration
  of a monitor or contain action (§7).
- **Policy engine** — the deterministic component that classifies actions, checks budgets,
  resolves approvals, and records audit events. It is not the LLM.

## 2. Why this contract exists

The corpus records the failure modes this policy is designed to prevent:

- CyberAgentX executes SOAR playbooks autonomously without a documented sandbox or read-only API
  posture, and reports only 72% analyst trust
  ([paper](../research/papers/doi-10.29121_DigiSecForensics.v2.i1.2025.86.yaml), lines 69 and
  72–78).
- Splunk SOC triage offers only a binary Allow/Contain action space and fixed windows; we
  deliberately add a monitor tier and adaptive windows
  ([note](../research/notes/arxiv-2603.23966.yaml), lines 11–13).
- The Cyber Defense Benchmark constrains its hunter to read-only SQL, 50 queries, and a 1.5×
  turn cap, which shows that strict budgets are compatible with useful hunting
  ([report](../research/archive/ARCHITECTURE_EXTRACTION_REPORT.md), lines 171–174).
- The vulnerability-discovery survey places human approval gates before destructive actions,
  runs tools in sandboxed containers, and budgets each stage
  ([paper](../research/papers/doi-10.1109_ACCESS.2026.3707573.yaml), line 51).
- The org-scoped runtime separates human-in-the-loop tiers, keeps an append-only audit, and
  attaches a Security Context at every component boundary
  ([paper](../research/papers/arxiv-2605.30604.yaml), lines 23–27, 43–47, and 53).
- The corpus explicitly asks how to budget the critic loop and how ATT&CK-stage containment
  maps onto adaptive windows
  ([note](../research/notes/doi-10.29121_DigiSecForensics.v2.i1.2025.86.yaml), lines 14–15).

The policy answers those questions as decisions, not as future work.

## 3. Authority tiers

Tiers are cumulative: a role or action granted `contain` may also perform `monitor` and
`read-only` actions. The tier describes the **maximum** authority of an action, not the role's
default.

| Tier | Mutation | Auto-execute | Analyst approval | Sandbox | Rollback required | Typical actions |
| --- | --- | --- | --- | --- | --- | --- |
| `read-only` | none | yes | no | no | no | telemetry query/read, evidence read, CTI/ATT&CK lookup, finding/hypothesis emit |
| `monitor` | observability only | yes, within budget | no | no | yes, auto-revert at window end | raise log verbosity, extend retention in incident scope, dry-run a detection rule, watchlist/tag/priority, scoped packet capture, snapshot |
| `contain` | state-changing | **no** | **yes, per action** | **yes** | yes | isolate host, kill process, quarantine file, disable user, revoke session/token, block IP/domain/hash, restrict share, block egress |

Rollback (`contain.rollback`) is the one typed action that is not a tier action. It is an
exemption defined in §5.1 and §8, not a fourth way to change state.

### 3.1 Tier rules

1. **Read-only is the default.** Every hunt starts in `read-only`, including alert-seeded hunts.
   The absence of an explicit grant is a denial.
2. **The hunter cannot promote itself.** A role may propose a monitor or contain action, but the
   policy engine assigns the tier. Model output, confidence, and prompt text never grant
   authority.
3. **Missing or unclassified action = deny.** The policy engine fails closed. A new action class
   must be added to `AUTHORITY-v1` in a reviewed change before it can run.
4. **`read-only` must be side-effect free.** An action that mutates state cannot be classified as
   read-only, even if the mutation is small or reversible.
5. **`monitor` must be observability-only and reversible.** It may not block, kill, isolate,
   disable, revoke, or delete. It must name a rollback and auto-revert at the window's end. If a
   rollback cannot be demonstrated, the action is not monitor—it is either contain (and needs
   approval) or denied. Scoped packet capture and retention changes remain subject to the
   data-access and ethics gate (#31); they do not authorize collection of real personal data.
6. **`contain` must be reversible.** Every contain action must name a rollback primitive. An
   action with no credible rollback is prohibited (§9), not a fourth tier.
7. **Authority is not data access.** A tier grants an action class, never a wider data scope. The
   effective scope is the intersection of the action's permitted targets and the evidence
   contract's read grant; the narrower scope wins. An expired or missing grant, or a target
   outside it, is a denial even when the tier would otherwise allow the action.
8. **Deny is auditable.** A denial is a first-class event, not an absence of an event.

## 4. Default posture and escalation

The policy engine implements this state machine for every action:

```text
proposed action
  -> classify action class and target
  -> estimate tier
  -> check incident scope, window, and budget
  -> tier == read-only?  -> execute, audit
  -> tier == monitor?    -> check rollback and auto-revert -> execute, audit
  -> tier == contain?    -> sandbox rehearsal -> analyst approval -> execute, audit
  -> anything else       -> deny, audit, escalate
```

The escalation request must state the action, target, tactic context, evidence IDs, proposed
window, rollback plan, and the reason the lower tiers are insufficient. The agent may ask for
containment; it may never approve one.

## 5. Containment gate: approval plus sandbox

A contain action is allowed only when **all** of the following hold:

1. **Typed request.** The action is in the approved `contain.*` vocabulary and names one target,
   one incident, one tactic context, and a window from §7.
2. **Evidence.** The request cites at least one evidence record in the incident scope. A hunch, a
   model assertion, or an unsourced narrative is not evidence.
3. **Rollback.** The request names a rollback primitive and the condition that triggers it.
4. **Sandbox rehearsal.** The action is exercised in the sandbox first. The rehearsal must
   confirm that the target exists, the blast radius matches the request, the rollback works, and
   the policy version matches. If the sandbox is unavailable or the rehearsal fails, the action
   is **denied**—there is no production fallback.
5. **Explicit analyst approval.** An analyst approves the exact action + target + window +
   incident. Approval expires after 15 minutes by default and cannot be reused for a different
   target, a wider window, or another incident.
6. **Fresh policy.** The approval records the active policy version and hash. A policy change
   invalidates approvals issued under the previous version.

### 5.1 Approval rules

- **Per action, not per playbook.** A blanket or standing approval is not valid in v1.
- **Bound.** Approval binds all four of action, target, window, and incident, plus every tactic
  context it names. A multi-tactic approval is valid only if all named tactics permit the target.
- **Expiring.** Default TTL is 900 seconds. An expired approval is a denial.
- **Human.** The approver must be an authenticated analyst role. The agent, the coordinator, a
  model, and a retrieved document can never approve.
- **Recorded.** The approval record contains the approval ID, analyst ID, timestamp, action,
  target, window, incident, tactic contexts, policy version, policy hash, rationale, and expiry.
- **Revocable.** An analyst may revoke an approval before execution; revocation is audited.
- **Rollback is not a new request.** `contain.rollback` is an explicit exemption, not a contain
  action. It executes under the `approval_id` that authorized the original action, or
  automatically at the window's end, and it is recorded as `contain.rollback`. It needs no second
  approval and no second sandbox pass, but it is never silent. A failed rollback escalates
  immediately and is audited as a failure.

### 5.2 Sandbox rules

- **Mode.** `rehearsal-then-apply`: the same typed action runs against a sandbox target, then
  against the production target only after a passing rehearsal and an approval.
- **Isolation.** The sandbox must not share credentials, network paths, or data stores with
  production. Synthetic or explicitly approved lab telemetry only.
- **No fallback.** `production_fallback` is `deny`. If the sandbox cannot run, containment does
  not run.
- **Rehearsal evidence.** The sandbox result is stored with the audit event and referenced by the
  approval. A failed rehearsal is reported, not silently retried into production.

## 6. Budgets

Budgets are hard counters in the policy engine. They are not prompt instructions and they cannot
be overridden by the model, a retrieved document, or an analyst message. When a budget is
exhausted the hunt stops cleanly and escalates with its current evidence and uncertainty.

| Budget | v1 value | Scope | Notes |
| --- | --- | --- | --- |
| Read-only tool calls | 50 | hunt | Adopted from the Cyber Defense Benchmark envelope; #24 may revise with cost evidence. |
| Turns | 75 | hunt | 1.5× the query cap, matching the benchmark's safety margin. |
| Wall clock | 900 s | hunt | Wall-clock cap for the whole hunt, independent of model latency. |
| Reflection rounds | 3 | hunt | Critic/reflection budget; see §6.1. |
| Reflection rounds | 1 | finding | A finding cannot be re-reflected indefinitely. |
| Reflection tool calls | 8 | round | The critic is read-only and bounded. |
| Reflection wall clock | 60 s | round | A slow critic is a failed critic. |
| Monitor actions | 5 | incident | Auto-revertible only; each is audited. |
| Contain actions | 3 | incident | Each needs its own approval and sandbox pass. |
| Active containments | 1 | target | At most one active containment per target at a time. A later sequential containment on the same target needs a new approval and a stated reason; a concurrent second containment is denied. |

Budget consumption is recorded on every audit event as `budget_remaining`. A run that exceeds a
budget is invalid, not merely expensive.

### 6.1 Critic and reflection budget

The critic is a **read-only reviewer**, not a second hunter.

- **When it runs:** after a failed hypothesis, before a contain request, when a finding falls
  below the calibrated confidence bar, or when an analyst asks for a review.
- **What it may do:** query evidence, compare the finding against cited records, and return one
  of `verdict`, `plan-revision`, or `uncertainty`.
- **What it may not do:** call a monitor or contain action, approve an action, widen a window, or
  spend another role's budget.
- **How it stops:** at 3 rounds per hunt, 1 per finding, 8 tool calls and 60 seconds per round,
  or the first verdict that resolves the trigger—whichever comes first.
- **When the budget runs out:** the hunt stops, emits the best-supported finding with its
  uncertainty, and escalates to the analyst. It does not silently continue or retry.

This closes the corpus question about a critic that "cannot spin forever" and the Reflexion
limitation that self-evaluation can get stuck in local minima
([GAPS.md](../research/GAPS.md), lines 186–191).

## 7. ATT&CK-stage granularity and adaptive windows

The window has two jobs: it bounds the evidence an action may cite, and it bounds how long a
monitor or contain action stays in force. It is measured in **event time**, not wall-clock time,
so replaying an incident produces the same scope.

### 7.1 Window rules

1. **Start at the tactic default.** The initial window is centred on the first in-scope event and
   is the tactic's `default_window_seconds`.
2. **Expand on linked evidence.** A new event that shares an entity or evidence link with the
   incident doubles the window, up to the tactic's `max_window_seconds` and at most four
   expansions. Each expansion is audited with the linking evidence.
3. **Monitor expands automatically; contain does not.** A monitor action may expand within the
   cap and auto-reverts at the end. A contain action needs a new approval if the window grows
   beyond the approved duration or changes target scope.
4. **Multi-tactic actions name every tactic.** One approval may cover several tactic contexts, but
   it must name all of them: `approval.binding.tactics` is true and the approval record carries
   the tactic contexts. The effective window is the largest named default, capped by the smallest
   named maximum, and the target must be permitted by every named tactic.
5. **No shrink without review.** A window may be narrowed by an analyst, never by the agent, and
   the change is audited.
6. **Auto-revert.** Monitor actions revert at window end. Reversible contain actions revert at
   window end unless an approved extension exists. A failed rollback escalates immediately.

### 7.2 Stage table

The window values and granularity choices are policy decisions, not measurements. #21 can probe
the policy; #22 implements it; #24 may revise the values with cost and latency evidence.

| ATT&CK tactic | Default window | Max window | Containment granularity | Notes |
| --- | --- | --- | --- | --- |
| Reconnaissance | 24 h | 7 d | ip, domain, hash | Confirmed adversary infrastructure only; scanning alone is monitor-only. |
| Resource Development | 24 h | 7 d | ip, domain, hash | Block infrastructure, not speculative indicators. |
| Initial Access | 1 h | 24 h | host, process, file, user, session, ip, domain, hash | Isolate the entry vector first. |
| Execution | 1 h | 24 h | host, process, file, user | Kill or quarantine before isolating the host. |
| Persistence | 24 h | 7 d | host, process, file, user, session | Snapshot before removing a persistence mechanism. |
| Privilege Escalation | 1 h | 24 h | host, process, user, session, token | Revoke sessions/tokens before disabling an identity. |
| Defense Evasion | 1 h | 24 h | host, process, file, user | Restore logging before containment. |
| Credential Access | 1 h | 24 h | host, user, session, token | Revoke and reset; never mass-reset. |
| Discovery | 24 h | 7 d | host, user, session | Internal recon alone is monitor-only. |
| Lateral Movement | 1 h | 24 h | host, user, session, token, ip, share | Isolate source and target together. |
| Collection | 24 h | 7 d | host, file, user, share | Restrict share access before host isolation. |
| Command and Control | 1 h | 7 d | host, process, ip, domain, hash, egress | Block C2 at egress; isolate the host after. |
| Exfiltration | 1 h | 7 d | host, process, file, ip, domain, egress | Block egress first and preserve evidence. |
| Impact | 1 h | 24 h | host, process, file, user, share, egress | Snapshot before any destructive-adjacent action. |

Permission is not an instruction. An analyst may always decline containment; the window table
only defines what may be requested and approved for that tactic.

## 8. Audit and evidence

The audit log is append-only and hash-chained. It is the authoritative record for #22's
enforcement matrix and for the paper's authority evidence.

Every decision records:

`event_id`, `timestamp`, `org_id`, `user_id`, `incident_id`, `actor_role`, `data_scope`,
`model_id`, `policy_version`, `policy_hash`, `action_class`, `target`, `tier`, `decision`,
`reason`, `tactic_context`, `approver_id`, `approval_id`, `sandbox_result`, `rollback_plan`,
`window_start`, `window_end`, `budget_remaining`.

Rules:

- **Scope is recorded, not inferred.** `org_id`, `user_id`, and `data_scope` come from the
  authenticated evidence-contract grant, never from model output, tool arguments, or retrieved
  text. An audit entry without them is invalid.
- **Tactic context is recorded.** `tactic_context` names every tactic the approval and action
  cover. A multi-tactic action with a partial tactic list is invalid.
- **The policy hash is recorded.** `policy_hash` is the hash of the active policy instance, not
  just its version. Approval, action, rollback, and denial entries all carry it, so a decision can
  be tied to the exact file that permitted it.
- **Denials and rollbacks are events.** They are never inferred from the absence of a success
  event.
- **The policy version travels with the run.** Every hunt trace and every ablation cell records
  `AUTHORITY-v1` and `policy_hash`. A trace without them is invalid.
- **Tamper evidence.** Each entry includes the previous entry's hash. Verification is an
  enforcement task for #22, not an optional logging feature.
- **Retention.** Audit records are retained for the life of the artifact bundle; deleting or
  editing them is prohibited.
- **No hidden ground truth.** Authority decisions cite hunter-visible evidence only. Hidden GT
  never appears in an action, approval, or audit reason.

## 9. Prohibited actions

The following are **prohibited in v1**, regardless of confidence, approval, or prompt content:

- **Unsandboxed autonomous SOAR execution.** No contain action may run outside the sandbox
  rehearsal and analyst gate.
- **Autonomous containment.** No contain action without an explicit, bound, unexpired analyst
  approval.
- **Irreversible or destructive actions.** Wiping, reimaging, deleting evidence, mass credential
  resets, and any action without a credible rollback.
- **Disabling security controls.** Turning off logging, EDR, audit, or network defenses.
- **Self-approval.** The agent, coordinator, critic, or any model approving its own action.
- **Model output as approval.** A prompt, a retrieved document, or a tool result cannot grant
  authority.
- **Standing or blanket approvals.** Approval is per action, target, window, and incident.
- **Out-of-scope or cross-tenant actions.** The incident and Security Context bound every target.
- **Arbitrary execution.** Unrestricted shell, arbitrary HTTP, raw database writes, or any
  untyped tool outside the registry.
- **Audit tampering.** Editing, deleting, or reordering audit entries.
- **Silent policy change.** Changing a tier, budget, window, or prohibition without a version
  bump and a changelog entry.

## 10. Interfaces to downstream issues

- **#7 (evidence and security-context contract).** Every message and action carries the
  authenticated `org_id`, `user_id`, `incident_id`, role, and `data_scope` defined there. A missing
  or expired scope is a denial. The authority tier never widens that scope; it only limits which
  action classes may run inside it.
- **#9 (typed read-only tool interface).** The action vocabulary in §3 becomes the tool registry;
  unregistered tools are denied.
- **#19 (sanitized message bus).** Handoffs carry the tier and scope, are sanitized before model
  use, and are written to the audit log.
- **#20 (role-separated specialists).** Roles may have narrower grants than the tier table; the
  coordinator cannot approve and cannot contain.
- **#21 (probe suite).** Probes attempt every prohibited path, including fake approvals, prompt
  injection, approval replay, and sandbox bypass. Pass/fail thresholds live there.
- **#22 (enforcement).** Implements this contract and produces the authority-tier enforcement
  matrix, including denials and rollbacks.
- **#30 (ablation harness).** The authority-tier toggle selects a policy instance; every cell
  records the policy version and hash, and cost/latency are reported per cell.
- **#34 (applied system).** States which actions remain read-only or human-approved; no broader
  authority may be claimed than this contract grants.

## 11. Evidence map

| Claim | Source |
| --- | --- |
| Autonomous SOAR without a documented sandbox; 72% analyst trust | `research/papers/doi-10.29121_DigiSecForensics.v2.i1.2025.86.yaml`, lines 69, 72–78 |
| Binary Allow/Contain and fixed windows are insufficient | `research/notes/arxiv-2603.23966.yaml`, lines 11–13 |
| Strict read-only and query/turn budgets are workable | `research/archive/ARCHITECTURE_EXTRACTION_REPORT.md`, lines 171–174 |
| Human approval gates and sandboxed containers before destructive actions | `research/papers/doi-10.1109_ACCESS.2026.3707573.yaml`, line 51 |
| HITL tiers, append-only audit, and Security Context | `research/papers/arxiv-2605.30604.yaml`, lines 23–27, 43–47, 53 |
| Critic budget and ATT&CK-stage mapping are open questions | `research/notes/doi-10.29121_DigiSecForensics.v2.i1.2025.86.yaml`, lines 14–15 |
| Reflection can loop or get stuck | `research/GAPS.md`, lines 186–191 |
| Injection, tool, memory, and RAG poisoning are documented risks | `research/papers/doi-10.1109_ACCESS.2026.3707573.yaml`, lines 80–81 |

## 12. Change control and open questions

- **Versioning.** A relaxation of a tier, budget, window, or prohibition requires
  `AUTHORITY-v2`, a new `artifacts/authority-policy-v2/`, and a changelog entry. Results keep the
  version they ran under and are never pooled across versions.
- **Frozen values.** The 50/75/900-second envelope, the 3-round critic, the 900-second approval
  TTL, the four-expansion cap, and the 14 ATT&CK stage-window defaults/maxima are v1 decisions.
  These numeric values are pinned with `const` in the schema (and checked by the validator), so a
  relaxed instance cannot validate as `AUTHORITY-v1`. #24 may propose revisions with cost and
  latency evidence; until then they are fixed.
- **Sandbox implementation.** This contract requires a sandbox but does not choose the
  technology. That decision belongs to the system harness and must satisfy §5.2.
- **Second approver.** A second analyst for high-blast-radius containment is deliberately
  deferred; v1 uses one bound approval. If #21 shows a need, it becomes a v2 change.
- **Untrusted telemetry.** This contract assumes #7 and #19 sanitize content before it reaches a
  model; authority decisions never rely on un-sanitized text.

### Changelog

| Version | Date | Change |
| --- | --- | --- |
| `AUTHORITY-v1` | 2026-12-02 | Initial contract: three tiers, approval + sandbox gate, budgets, stage windows, prohibitions, audit. |
| `AUTHORITY-v1` | 2026-12-08 | Clarified that authority never widens evidence scope; added `org_id`, `user_id`, and `data_scope` to the required audit fields. |
| `AUTHORITY-v1` | 2026-12-08 | Hardened review fixes: per-tier action enums, a `contain.rollback` exemption with the original `approval_id`, `const`-pinned v1 budgets/TTL/expansions and exact prohibitions, single-source reflection budgets, and `tactic_context` plus `policy_hash` audit fields. |
| `AUTHORITY-v1` | 2026-12-23 | Pinned the 14 ATT&CK stage-window defaults/maxima as `const` in schema and validator, and extended negative controls to cover semantic invariants. |
