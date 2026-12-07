# Issue #7: evidence contract implementation and review notes

[Issue #7](https://github.com/Darth-218/LBATH/issues/7) asked how a reviewer
can verify a finding against the original telemetry without giving the model
or another organization access to that telemetry. The decisions are in the
[contract](../../paper/evidence-contract.md); [PR #44](https://github.com/Darth-218/LBATH/pull/44)
contains the schema, worked example and conformance checks. All examples here
are synthetic.

## Decisions behind the first revision

| Question we faced | Decision |
| --- | --- |
| What is the source of truth when a summary changes? | Keep the exact raw bytes, the normalization and the summary under separate handles. A finding cites the representation it used and its native event and index. A new summary cannot replace either parent. |
| Does verifying a citation entitle an analyst to the raw log? | An ordinary scoped read can verify the raw locator and digest. Inspecting identifying bytes requires a separate purpose-bound human grant. Org, incident, user, role and concrete indices are rechecked; knowing a handle grants nothing. A multi-source finding is released only when all its sources are in scope. |
| What can be passed on or remembered? | Verify the source and rebuild tool results and handoffs from approved observation codes and incident-issued tokens. Log text is not an instruction, and a generated claim in memory keeps its citations and all its source restrictions. |
| Where can an identity be recovered? | Keep token reversal in a separate restricted vault. The model, message bus and evaluator receive neither original identities nor the mapping. |

## What the review caught

The original single-source fixture passed nine tests. Its three evidence rows
also matched PR #40's JSON Schema. Neither check exercised data-stream index
names or the evaluator's runtime uniqueness rules.

| Case | Observed before the fix | Resolution and regression check |
| --- | --- | --- |
| Two source systems both report `evt-0042` | Two distinct events produced six valid rows, but the evaluator indexed only one event. It keys on `event_id` alone. | Keep native locators for citations and derive each evaluator ID from the full locator. The login and the network flow now load as two events; reversing the input or exporting one source alone does not change their keys. |
| A concrete OpenSearch index begins with `.` | The first-character check rejected `.ds-logs-000001` in the snapshot, citation and access scope. OpenSearch [returns the backing index in `_index`](https://docs.opensearch.org/latest/im-plugin/data-streams/). | The schema accepts a literal dot-prefixed partition. The worked grant names `.ds-lab-network-000001` explicitly. A narrower grant is still denied; `*`, `?` and index lists are rejected. |
| A source delivers the same event twice | The store example retained three distinct handles, but the PR's row-by-row export emitted six. JSON Schema accepted them; the loader raised `duplicate evidence record_id 'r-a001'`. | Export from verified handles, once per handle. Replaying the event adds zero rows; appending a revised summary adds exactly one. Reusing an old handle for different bytes or a different binding still fails. |

The [worked fixture](example.json) keeps `r-a002` tied to
`(lab-auth-0001, evt-0042)` and `r-n002` tied to
`(.ds-lab-network-000001, evt-0042)`. The [exporter](evidence_export.py)
changes only the evaluator's event key; analysts still use the original
citations. The [first PR revision](https://github.com/Darth-218/LBATH/commit/76206002bd0d3378cf470891e5e846db4e50017a)
copied native IDs into the example export. Its stored snapshots and citations
can be read unchanged. When adapting an old snapshot to a new run, translate event
references on the scoring side using the same full locator. A bare native ID
shared by two sources does not identify which event a label refers to. Keep
already-frozen bundles and their original answer keys together.

## Reproduce the checks

From the repository root, with the dependencies in
[`research/requirements.txt`](../../research/requirements.txt) installed:

```sh
python3 -B artifacts/evidence-contract-v1/test_contract.py -v
bash scripts/check.sh docs
git diff --check origin/main...HEAD
```

For the integration regression, use the actual `load_bundle` function from
[PR #40 at `96fbedf95549`](https://github.com/Darth-218/LBATH/blob/96fbedf95549800dd997da7c79e8177425b4faf3/evaluation/lbath_eval/bundle.py).
That PR is independent of #7. If the commit is missing locally, fetch it
with `git fetch origin refs/pull/40/head`. The following uses its evaluation
directory without switching branches:

```sh
eval_dir=$(mktemp -d)
git archive 96fbedf95549800dd997da7c79e8177425b4faf3 evaluation | tar -x -C "$eval_dir"
PYTHONPATH="$eval_dir/evaluation" python3 -B artifacts/evidence-contract-v1/check_evaluator.py -v
```

The [integration test](check_evaluator.py) adds both sources, an exact retry,
and a finding citing both normalized handles to a synthetic run bundle. The
loader must retain **six** new records, **two** new event keys, and both
finding references. This tests the consumer's lookup behavior as well as the
JSON shape. On this revision all 13 contract tests and the loader integration
test passed. These checks do not measure a hunter on live telemetry.

## Validation environment and handoff

- The system Python lacked `jsonschema`, and the temporary environment from
  the first run did not persist. Recreating a virtual environment and running
  `python -m pip install -r research/requirements.txt` supplied the existing
  project dependencies. No dependency change was needed.
- GitHub HTTPS timed out during fetch/push on the original branch. A normal
  retry succeeded; the remote commit and PR head were checked. GitHub's `links`
  check covers Markdown links; the Python checks above are run separately.
- For [#8](https://github.com/Darth-218/LBATH/issues/8), keep each source's
  concrete index and native event ID. For [#10](https://github.com/Darth-218/LBATH/issues/10),
  keep record handles stable across retries and verify the selected scope
  before export. The identity service, vault and live store enforcement are
  runtime responsibilities; the Phase 0 fixture supplies synthetic grants.
