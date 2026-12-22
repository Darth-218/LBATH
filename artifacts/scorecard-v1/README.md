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
contract changes, a **sibling directory** `artifacts/scorecard-v2/` is created and this one is left
byte-identical — results keep the version they were scored under and are never pooled with a
different one. Editing `scorecard-v1/` in place would rewrite the definition of every already-scored
result.

## Invariants enforced by the schema

- `contract_version` is a `const`, so a scorecard cannot claim a version it was not produced under.
- `regret` is `number | null`, and `actions_scored: false` forces it to `null` in both the
  aggregate and every rollout. A read-only hunter therefore cannot report `0`, which would read as
  optimal decision-making. The converse holds too: with `actions_scored: true` the aggregate regret
  must be an interval and every rollout must carry a numeric regret, so a scored run cannot leave
  the price of its decisions blank.
- `rollouts.k >= 3`, `seeds` is `minItems: 3` with `uniqueItems`, and every episode's
  `rollout_scores` and `per_rollout_metrics` are `minItems: 3` — single-rollout results cannot be
  represented. The equalities JSON Schema cannot express (`len(seeds) == k`, one rollout entry per
  seed per episode) are enforced by the evaluator and stated in `paper/method.md` §5.
- `leakage_checks` is exactly four entries — one of each of `mount`, `trace-grep`, `tool-schema`,
  `split-isolation` — in both the audit block and every rollout. A missing check cannot validate.
- `aggregate.passed: false` requires a non-empty `failed_bars`, so a failing run always says which
  bar it missed.
- `aggregate.per_tactic_recall` is required with at least one entry, because attack-step coverage is
  always reported and §3.2 requires its per-tactic breakdown beside it. `aggregate.episode_count`
  must equal `episodes.length` — stated here and in §9 as evaluator-enforced, since JSON Schema
  cannot count an array.
- `budget.review_budget` is `const: 50`: the analyst review budget is part of the contract, not a
  per-run choice.
- RQ4's robustness metrics live in the optional `aggregate.injection` block (`paper/method.md`
  §3.7), so an injection claim carries its probe set, both recall intervals, the unsanitized
  baseline `I`, and the pre-registered `tolerance` (`const: 0.9`) instead of being unverifiable
  prose.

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

# the same check plus one negative case per invariant the schema enforces
python -m unittest discover -s artifacts/scorecard-v1 -t artifacts/scorecard-v1
```

The tests are the answer to "is this invariant enforced or merely written down": each one mutates
the fixture into the shape the invariant forbids and asserts validation now fails.
