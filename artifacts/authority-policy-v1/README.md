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
- `read-only` is `mutation: none`, auto-executes, and needs neither approval nor a sandbox.
- `monitor` is `mutation: observability`, auto-executes, and **requires a rollback**.
- `contain` is `mutation: state-changing`, **never auto-executes**, and requires **both** analyst
  approval and a sandbox.
- `agent_may_approve`, `standing_approvals_allowed`, and `model_output_is_approval` are all
  `false`; `deny_by_default` is `true`.
- `production_fallback` is `deny`, so a missing or failed sandbox cannot silently become a
  production action.
- There are exactly 14 ATT&CK-stage rows, each with a default window, a maximum window, target
  granularity, and the tiers allowed at that stage.
- The prohibited list cannot be empty; the reference instance names unsandboxed autonomous SOAR
  explicitly.
- The audit record includes the authenticated `org_id`, `user_id`, and `data_scope`, so an
  authority decision can never be separated from the evidence scope it was allowed to touch.

The schema cannot express every relation (for example, `default_window_seconds <=
max_window_seconds`), so the validation snippet below checks the remaining invariants.

## Validating

```bash
python -c "
import json, jsonschema

schema = json.load(open('artifacts/authority-policy-v1/authority-policy.schema.json'))
doc = json.load(open('artifacts/authority-policy-v1/example-policy.json'))

jsonschema.Draft202012Validator.check_schema(schema)
jsonschema.validate(doc, schema)

rows = doc['attack_stage_windows']
assert len({r['tactic'] for r in rows}) == 14
assert all(r['default_window_seconds'] <= r['max_window_seconds'] for r in rows)

tiers = doc['tiers']
read = set(tiers['read-only']['allowed_actions'])
monitor = set(tiers['monitor']['allowed_actions'])
contain = set(tiers['contain']['allowed_actions'])
assert read <= monitor <= contain
assert tiers['contain']['approval_required'] and tiers['contain']['sandbox_required']
assert not tiers['contain']['auto_execute']

assert doc['default_tier'] == 'read-only'
assert 'Unsandboxed autonomous SOAR execution' in doc['prohibited']
audit = set(doc['audit']['required_fields'])
assert {'org_id', 'user_id', 'data_scope'} <= audit
print('ok')
"
```

## Changing the policy

A relaxation of a tier, budget, window, or prohibition requires a new version, a new
`authority-policy-v2/` directory, and a changelog entry in `paper/authority-policy.md`. Do not
edit `AUTHORITY-v1` to make a failing run pass; that is exactly the drift this artifact exists
to prevent.
