# Reproducing a published run

Issue: [#14 R-09 Make hunts reproducible from published artifacts](https://github.com/Darth-218/LBATH/issues/14).

A score is only evidence if a reviewer can re-derive it. This directory holds
the mechanism that makes that possible: one **reproduction manifest** per
published run, a verifier that must reproduce its scorecard exactly, and an
audit that refuses to publish the answer key.

```
reproduce/
  manifest.schema.json   # provenance format for one published run
  manifests/             # one manifest per published run
  verify.py              # re-score and compare hashes (--record to write hashes)
  leakage_audit.py       # pre-publication leakage gate
  tests/
```

## What counts as published

Four things must exist for a run to be reviewable, and the manifest records
where each one is pinned:

| Artifact | Where it lives | Recorded as |
| --- | --- | --- |
| Code | the repository, at a commit | the commit the manifest was recorded on |
| Prompts and configs | the hunter's config, hashed by the harness | `hunter.config_sha256` in the run bundle |
| Seeds | the run bundle | `rollouts.seeds` and `rollouts.bootstrap_seed` |
| Traces | the run bundle | `episodes[].rollouts[].retrieval.trace` |

The scorecard already carries the config hash, seeds, and model version
(`paper/method.md` §10), so a scorecard alone identifies *what* was run. The
manifest adds *what it was run against* and *what number it must produce*.

## Clean-checkout reproduction

From a fresh clone, with no state outside the repository:

```sh
git clone https://github.com/Darth-218/LBATH.git
cd LBATH
python -m pip install jsonschema PyYAML

python reproduce/verify.py reproduce/manifests/evaluator-fixture.yaml
```

On Windows, prefix with `PYTHONIOENCODING=utf-8` if your console is not UTF-8.
Expected output:

```
ok    bundle: present at evaluation/tests/fixtures/mini_bundle.json
ok    bundle hash: matches manifest
ok    ground truth: present at evaluation/tests/fixtures/gt
ok    ground-truth digest: matches manifest
ok    experiment id: bundle says E900-evaluator-fixture
ok    evaluator version: 0.1.0 (recorded 0.1.0)
ok    scorecard hash: 1b11fb5a...
PASS  reproduced 1b11fb5a...
```

`verify.py` exits non-zero on any mismatch, so it can gate a release without
anyone reading its output.

> **Limitation.** Hidden ground truth is deliberately not committed
> (`evaluation/hidden/README.md`). A real run can therefore only be reproduced
> by a reviewer who has that directory; the manifest records its digest so they
> can confirm they have the same one. The fixture used above ships synthetic
> ground truth under `evaluation/tests/fixtures/gt/`, which is why the
> clean-checkout command works end to end today.

### Two hashes, and exactly what they cover

**Directory digest** for a ground-truth directory: every file below the
directory, excluding `__pycache__`, is listed as `{"path": <POSIX relative
path>, "sha256": <file hash>}`, the list is sorted by path, serialized as JSON
with sorted keys and no whitespace, and hashed. Sorting makes it independent of
filesystem order; hashing JSON keeps the file boundary explicit.

**Canonical scorecard**: the scorecard as written, with `audit.generated_at`
removed, serialized as JSON with sorted keys and no whitespace, hashed. The
timestamp is the only field a rerun may change — everything else, including the
bootstrap intervals, is derived from the bundle's fixed seeds.

## Recording a manifest

Copy an existing manifest, point `bundle.path` and `ground_truth.path` at the
new run's inputs (paths are relative to the repository root, so a manifest
keeps working after a re-clone), then:

```sh
python reproduce/verify.py reproduce/manifests/<experiment-id>.yaml --record
```

`--record` refuses to overwrite an existing manifest without `--force`. An
accepted run is immutable: rerunning produces a *new* manifest, not an edited
one. Manifests are generated output — do not hand-edit the hashes.

The manifest format is versioned (`manifest_version: 1`); changing what a field
means requires a version bump, not a quiet edit.

## No proprietary-only dependency

The scoring path is `jsonschema` plus the Python standard library; the harness
adds `PyYAML`, already used by `research/`. Nothing here calls a hosted service,
a proprietary campaign generator, or a model API. `verify.py` records the
evaluator version — a mismatch is fatal because it can change scoring
semantics — and the installed package versions, which are reported as warnings
only.

## Leakage checks

There are two layers, deliberately separate. Neither replaces the other.

### At score time (inside the evaluator)

Frozen in `SCORECARD-v1` (`paper/method.md` §7) and reported in every
scorecard's `audit.leakage_checks`. A failed check invalidates the run.

| Check | What it proves | Who produces it |
| --- | --- | --- |
| `mount` | the ground-truth path was not mounted into the hunter workspace | harness attests |
| `tool-schema` | no tool response carries a ground-truth field | harness attests |
| `split-isolation` | holdout tenants and windows are disjoint from development data | harness attests |
| `trace-grep` | no retrieval query contained a ground-truth identifier | evaluator computes |

### Before publication (this directory)

`leakage_audit.py` covers what the score-time checks cannot see: the repository
a reviewer reads.

```sh
python reproduce/leakage_audit.py \
    --ground-truth evaluation/hidden/<dataset> \
    --scan paper results artifacts
```

| Check | What it proves |
| --- | --- |
| `published-gt` | no ground-truth file is tracked by git, anywhere — it asks git rather than trusting `.gitignore` |
| `label-pairing` | no published line names a ground-truth tactic next to an event or step id from that same step |

The distinction that matters: **identifiers are not the secret, labels are.**
The hunter legitimately sees event ids in the telemetry; what must never be
published is the pairing of an id with the step or tactic it belongs to, or the
ground-truth file itself. That is why the audit flags a line that combines both
and leaves a tactic name on its own alone.

This needs hidden ground truth, so it runs locally as a pre-publication gate and
not in CI. `--allow-tracked` acknowledges the synthetic test fixture only; it
must never be used for real ground truth.

When scanning a directory the audit skips `tests/`, because test code contains
synthetic leak samples on purpose. A file named explicitly is always scanned.

## Status and what is still missing

Delivered here: the manifest format, the verifier, the two publication gates,
and a committed manifest proving the loop works on the synthetic fixture.

Still outstanding, and the reason this issue is `Refs #14` rather than `Closes`:

- **Prompts and traces from a real hunt.** Nothing produces them yet — the
  single-hunter baseline is #18, with the hypothesis and citation work in #16
  and #17. Until one exists, only the evaluator's inputs can be published.
- **Experiment registry.** #28 assigns the stable experiment IDs and indexes
  manifests next to paper outputs; the IDs in `manifests/` are placeholders
  until then.
- **Real-data reproduction.** Blocked on approved telemetry access (#31).
