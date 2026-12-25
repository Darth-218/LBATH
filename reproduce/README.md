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
| Code | the repository, at a commit | `code.commit`, from `git rev-parse HEAD`, plus `code.dirty` |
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
python3.12 -m pip install jsonschema PyYAML
python3.12 reproduce/verify.py reproduce/manifests/evaluator-fixture.yaml
```

The manifest was recorded with Python 3.12 (`3.12.13`) and `jsonschema`
`4.25.0`. A different 3.12.x patch only warns; a different Python major.minor
fails. If you use `nix-shell`, it must provide Python 3.12. Expected output:

```
ok    command: python reproduce/verify.py reproduce/manifests/evaluator-fixture.yaml
ok    bundle: present at evaluation/tests/fixtures/mini_bundle.json
ok    bundle hash: matches manifest
ok    ground truth: present at evaluation/tests/fixtures/gt
ok    ground-truth digest: matches manifest
ok    experiment id: bundle says E900-evaluator-fixture
ok    code commit: HEAD <commit>
ok    evaluator version: 0.1.0 (recorded 0.1.0)
ok    python version: 3.12.13 (recorded 3.12.13)
ok    scorecard hash: 1b11fb5a...
PASS  reproduced 1b11fb5a...
```

`verify.py` exits non-zero on any mismatch, so it can gate a release without
anyone reading its output. A manifest can only name paths inside the
repository: absolute paths and `..` segments are rejected by the schema *and*
by the loader that resolves them, so a manifest cannot read a reviewer's disk
and cannot point outside the checkout it claims to describe.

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
filesystem order; hashing JSON keeps the file boundary explicit. File hashes
normalize CRLF to LF, so a Windows checkout hashes the same as the Linux CI
checkout.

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

Recording pins four things a reviewer can check:

- `code.commit` from `git rev-parse HEAD`, and `code.dirty` from the working
tree. It refuses to record at all when git cannot name a commit.
- `environment.python` (major.minor.micro) and the evaluator version.
- `command`, generated as `python reproduce/verify.py <this manifest>`.
- the two input hashes and the expected scorecard hash.

Verification reads those back rather than trusting them. The recorded `command`
must name the manifest being verified, and the interpreter and evaluator must
match: a different major.minor, or a different evaluator version, is fatal
because both can change scoring. A patch-level Python difference only warns. A
later commit is acceptable only while `evaluation/` is unchanged since the
recorded one, which is why a manifest still verifies after a docs-only commit;
the evaluator tree is what scoring depends on.

Re-recording a manifest after its own commit lands therefore takes two steps:
record at the new `HEAD`, then commit the recorded file. The commit recorded in
the manifest is then the parent of the commit that contains it, which is why the
`evaluation/`-unchanged rule exists.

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
    --scan paper results experiments artifacts
```

The default targets are `paper`, `results`, `experiments`, `artifacts`,
`reproduce` and `README.md`; pass `--scan` for anything else.

| Check | What it proves |
| --- | --- |
| `published-gt` | no ground-truth file is tracked by git, anywhere — it lists every tracked file and reports one inside the GT directory, one byte-identical to a GT file, or one that parses as the same episode |
| `label-pairing` | no ground-truth tactic appears within 3 lines of an event or step id from that same step, which catches a re-serialized JSON object as well as a single line |
| `scan-coverage` | every candidate publication file was actually read; one larger than `--max-bytes` fails the gate instead of being skipped |

The distinction that matters: **identifiers are not the secret, labels are.**
The hunter legitimately sees event ids in the telemetry; what must never be
published is the pairing of an id with the step or tactic it belongs to, or the
ground-truth file itself. That is why the audit flags a line that combines both
and leaves a tactic name on its own alone.

This needs hidden ground truth, so it runs locally as a pre-publication gate and
not in CI. `--allow-tracked` accepts only paths under
`evaluation/tests/fixtures/` — the synthetic fixture — and rejects anything else
outright, so it cannot be used to wave real ground truth through.

The gate **fails closed**. If git is unavailable or the directory is not a
checkout, `published-gt` fails: "cannot tell" is not "safe". A source tarball
without history can pass `--allow-unverifiable-git`, which is an explicit,
visible override rather than a silent skip.

Scanned suffixes cover the surfaces a result is actually published on: Markdown
and reStructuredText, YAML/JSON/JSONL, CSV and TSV (issue #12 asks for CSV
results), LaTeX, HTML and prompt files. `--max-bytes` raises the per-file limit.

When scanning a directory the audit skips `tests/`, because test code contains
synthetic leak samples on purpose. A file named explicitly is always scanned.

## Status and what is still missing

Delivered here: the manifest format, the verifier, the publication gates, and a
committed manifest proving the loop works on the synthetic fixture. The suite is
34 tests (`python -m unittest discover -s reproduce/tests -t reproduce`), and
`.github/workflows/reproduce.yml` runs it with the fixture verifier in CI.

`verify.py` prints `FAIL` for every bad input — a bundle, a scorecard, or a
ground-truth file the evaluator rejects — and never a traceback, so it can be
wrapped by a release script without parsing stderr.

Still outstanding, and the reason this issue is `Refs #14` rather than `Closes`:

- **Prompts and traces from a real hunt.** Nothing produces them yet — the
  single-hunter baseline is #18, with the hypothesis and citation work in #16
  and #17. Until one exists, only the evaluator's inputs can be published.
- **Experiment registry.** #28 assigns the stable experiment IDs and indexes
  manifests next to paper outputs; the IDs in `manifests/` are placeholders
  until then.
- **Real-data reproduction.** Blocked on approved telemetry access (#31).
