# Scorecard contract — `SCORECARD-v1`

Citable artifact produced by R-00 (issue #5). It is the machine-readable half of the evaluation
contract; the prose half is [`paper/method.md`](../../paper/method.md).

- `scorecard.schema.json` — JSON Schema (draft 2020-12) for one evaluator output.
- `example-scorecard.json` — schema test fixture. **Synthetic values; not a measurement, never
  citable in a paper table.**

## Why this is not an experiment bundle

The `<experiment-id>/` layout in [`../README.md`](../README.md) is for immutable run bundles:
`config.yaml`, `prompts/`, `seeds.txt`, `traces/`, `hashes.txt`. A metric contract is not a run —
it is the definition every run is scored against. It lives here as a versioned artifact so that a
table can say "scored under `SCORECARD-v1`" and the definition it names is fixed and reviewable
rather than buried in evaluator code.

## How to cite it

Every paper table and figure names two things:

1. the experiment ID of the run (`E###-short-name`), and
2. `SCORECARD-v1`.

The evaluator (#12) writes instances that validate against `scorecard.schema.json`. When the
contract changes, this directory gains `scorecard-v2/` and the old one stays — results keep the
version they were scored under and are never pooled with a different one.

## Invariants enforced by the schema

- `contract_version` is a `const`, so a scorecard cannot claim a version it was not produced under.
- `regret` is `number | null`, and `actions_scored: false` forces it to `null` in both the
  aggregate and every rollout. A read-only hunter therefore cannot report `0`, which would read as
  optimal decision-making.
- `rollouts.k >= 3` and `seeds` is `minItems: 3` — single-rollout results cannot be represented.
- `leakage_checks` is `minItems: 3` and names are constrained to the four defined checks.
- `aggregate.passed` is only meaningful with `failed_bars`, so a failing run always says why.

## Validating

```bash
python -c "
import json, jsonschema
schema = json.load(open('artifacts/scorecard-v1/scorecard.schema.json'))
doc = json.load(open('artifacts/scorecard-v1/example-scorecard.json'))
jsonschema.Draft202012Validator.check_schema(schema)
jsonschema.validate(doc, schema)
print('ok')
"
```
