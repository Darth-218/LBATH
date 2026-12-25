# Authority policy contract — `AUTHORITY-v1`

Citable artifact produced by R-01 (issue #6). It is the machine-readable half of the action
authority contract; the prose half is
[`paper/authority-policy.md`](../../paper/authority-policy.md).

- `authority-policy.schema.json` — JSON Schema (draft 2020-12) for one authority policy instance.
- `example-policy.json` — the default `AUTHORITY-v1` instance. **A policy, not a measurement.**
  No value in it is an empirical result or a paper number.

## Why this is not an experiment bundle

The `<experiment-id>/` layout in [`../README.md`](../README.md) is for immutable run bundles:
`config.yaml`, `prompts/`, `seeds.txt`, `traces/`, `hashes.txt`. An authority policy is not a
run — it is the rule every run is checked against. It lives here as a versioned artifact so that
an enforcement matrix, an ablation cell, or an applied-system statement can say "run under
`AUTHORITY-v1`" and the definition it names is fixed and reviewable rather than buried in code.

## How to cite it

Every paper table, figure, and applied-system boundary statement names:

1. the experiment ID of the run (`E###-short-name`) or the enforcement matrix it comes from, and
2. `AUTHORITY-v1`.

The policy engine (#22) reads an instance of this schema; the ablation harness (#30) records the
contract version and policy file hash in every trace. When the contract changes, this directory
gains `authority-policy-v2/` and the old one stays — results keep the version they ran under and
are never pooled with a different one.

## Invariants enforced by the schema

- `contract_version` and `default_tier` are `const`, so a policy cannot claim a version or a
  default posture it was not produced under.
- Each tier's `allowed_actions` is restricted to its own action classes: `read-only` cannot list a
  `monitor.*` or `contain.*` action, and `monitor` cannot list a `contain.*` action. The tiers are
  still cumulative by construction.
- `read-only` is `mutation: none`, auto-executes, and needs neither approval nor a sandbox.
- `monitor` is `mutation: observability`, auto-executes, and **requires a rollback**.
- `contain` is `mutation: state-changing`, **never auto-executes**, and requires **both** analyst
  approval and a sandbox.
- `contain.rollback` is not a contain action. The `rollback` object makes it exempt from a second
  approval and sandbox, requires the original `approval_id`, auto-reverts at window end, and
  escalates immediately on failure.
- `agent_may_approve`, `standing_approvals_allowed`, and `model_output_is_approval` are all
  `false`; `deny_by_default` is `true`.
- `production_fallback` is `deny`, so a missing or failed sandbox cannot silently become a
  production action.
- The v1 budgets, the 900-second approval TTL, the four-expansion cap, and the 14 ATT&CK
  stage-window defaults/maxima are pinned with `const`. A relaxed value cannot validate without a
  version bump. Reflection budgets live only in `budgets`; the critic names `budgets` as their
  source and does not duplicate them.
- There are exactly 14 ATT&CK-stage rows, each pinned to its v1 tactic, default/max window, target
  granularity, and allowed tiers.
- `prohibited` is exactly the eleven v1 prohibitions. Removing, replacing, or relaxing one fails
  validation, so "unsandboxed autonomous SOAR is ruled out" is enforced, not just stated.
- Approval binding includes every tactic context it names, and the audit fields include
  `org_id`, `user_id`, `data_scope`, `tactic_context`, and `policy_hash`, so an authority decision
  can never be separated from its evidence scope, tactics, or the exact policy instance.

The schema cannot express every relation cleanly, so the checked-in validator below also asserts
cross-field invariants (for example, cumulative tier sets and window ordering).

## Validating

```bash
python artifacts/authority-policy-v1/validate.py
```

`validate.py` checks the schema metaschema, validates `example-policy.json`, asserts the
cross-field invariants, and runs negative controls that must be rejected by schema or semantic
validation. CI runs it in `.github/workflows/docs.yml`, and `scripts/check.sh docs` runs it
locally. Do not hand-run a shorter snippet and call the contract verified.

## Changing the policy

A relaxation of a tier, budget, window, or prohibition requires a new version, a new
`authority-policy-v2/` directory, and a changelog entry in `paper/authority-policy.md`. Do not
edit `AUTHORITY-v1` to make a failing run pass; that is exactly the drift this artifact exists
to prevent.
