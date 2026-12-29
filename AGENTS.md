# Agent workflow

This file is the operating contract for coding agents working on LBATH. It
supplements [`BRANCHING.md`](BRANCHING.md), [`ROADMAP.md`](ROADMAP.md), the
artifact guides, and issue-specific acceptance criteria. If an instruction
conflicts with the user or the repository, stop and ask.

## Project context

LBATH is a graduation project with three linked deliverables:

- a conference paper;
- a thesis;
- an applied LLM-based agentic threat-hunting system.

Use these files as the source of truth:

- [`ROADMAP.md`](ROADMAP.md) for phases, research questions, evidence gates,
  dependencies, and publication/applied-system tracks;
- [`BRANCHING.md`](BRANCHING.md) for branch and pull-request policy;
- [`README.md`](README.md) for the repository entry point;
- [`research/CONVENTIONS.md`](research/CONVENTIONS.md) for research-corpus rules;
- GitHub issues for ownership, scope, acceptance criteria, and status.

If you are acting for a teammate, confirm which `M1`–`M5` label and person you
are representing before editing. Do not guess ownership.

## Ownership and scope

Work only on an open issue that carries the intended member's `M1`–`M5` label
and is assigned to that member. Labels remain the source of truth; the snapshot
below is only a convenience.

| Label | Member | Issues |
| --- | --- | --- |
| `M1` | OmarHesham2356 | #5, #12, #13, #14, #28, #29 |
| `M2` | lBebol | #7, #8, #9, #10, #11, #23 |
| `M3` | jannahashraf | #1, #15, #16, #17, #18, #24 |
| `M4` | ahmedmaboud | #6, #19, #20, #21, #22, #30 |
| `M5` | Darth-218 | #26, #27, #31, #32, #33, #34, #64, #65, #66 |

Issue #1 is legacy and mostly complete; audit it before extending it. Issues
#5–#24 are the original roadmap, #26–#34 are the publication/applied-system
track, and #64–#66 are the prior-research replication track. PRs #25 and #35 are
not issues; do not recreate them.

Rules:

- Do not change issue labels, assignees, milestones, or project settings.
- Do not start an issue whose dependencies are still open.
- If an issue is blocked, record the blocker and stop; do not silently switch to
  another issue.
- If you find an unrelated gap, propose a new issue instead of expanding scope.
- Keep one logical change per branch and keep pull requests small.

## Start-of-session checklist

1. Run `git status --short --branch`. If uncommitted work exists, do not stash,
   drop, clean, or overwrite it; stop and ask.
2. Run `git fetch origin`, switch to `main`, and fast-forward before creating a
   branch. Never start work from a stale or unrelated branch.
3. Run `gh issue view <number>` and confirm the issue is open, assigned, labeled,
   and has clear acceptance criteria.
4. Check `ROADMAP.md` dependencies and search open pull requests for existing
   work on the same issue.
5. State a short plan and the acceptance criteria before making changes.
6. Identify which paths will change and which validation commands apply.

## Workflow

- Follow [`BRANCHING.md`](BRANCHING.md): `main` is trunk and is PR-only.
- Create a short-lived branch from current `origin/main` with one of the approved
  prefixes: `feat/`, `fix/`, `docs/`, or `research/`.
- Do not commit or push directly to `main`.
- Agents may edit, validate, commit, push a feature branch, and open a pull
  request. Agents must not merge, approve, dismiss reviews, delete branches,
  create tags/releases, or change repository settings.
- Rebase on current `main` before requesting review. Do not force-push a branch
  after review has started without explicit approval.
- Use commit messages matching repository history, for example
  `docs: add agent workflow`, `feat(research): add ...`, or
  `fix(research): correct ...`.
- Stage explicit paths. Do not use `git add .`, `git add -A`, or `git commit -a`.
- Do not reformat, rename, or clean up unrelated files.

## Validation

Run the checks that match the changed paths. Do not claim a check passed if it
was not run.

Use `bash scripts/check.sh docs`, `bash scripts/check.sh research`,
`bash scripts/check.sh replication`, or `bash scripts/check.sh all` as a
convenience wrapper. The individual commands below remain authoritative.

### Documentation-only changes

- Run `git diff --check`.
- Verify every relative Markdown link resolves to an existing file.
- Inspect `git diff --stat` and `git status --short`.
- If any research source or generated research file changed, use the research
  validation below instead.
- Docs-only pull requests may have no CI checks because the research workflow
  only runs on `research/**`; report that and list the local checks you ran.

### Research changes

Run:

```sh
nix-shell --run "python research/scripts/validate.py && python research/scripts/render.py && python research/scripts/render.py --check"
```

If Nix is unavailable, use the repository Python environment and install the
declared dependencies first:

```sh
pip install -r research/requirements.txt
python research/scripts/validate.py
python research/scripts/render.py
python research/scripts/render.py --check
```

### Replication changes

Run:

```sh
nix-shell --run "python replication/scripts/test_validate.py && python replication/scripts/test_pilots.py && python replication/scripts/validate.py"
```

If Nix is unavailable, install `research/requirements.txt` and run the same
Python commands; `bash scripts/check.sh replication` wraps both paths. Follow
[`replication/README.md`](replication/README.md) for catalog, protocol, source
pinning, and raw-data rules.

### Code changes

Run the repository-defined tests, lint, and type checks. If no harness exists
yet, stop and propose one; do not invent commands or skip validation silently.

### Reporting

- Include the exact commands and a concise pass/fail summary in the pull request.
- If a check cannot run because of a missing tool, network restriction, or
  environment problem, report the exact error and stop rather than bypassing it.
- Never use `--no-verify`, skip hooks, or edit CI to hide a failure.
- If checks are still pending, say so and wait.

## Self-review before committing

- Review `git diff --stat`, `git diff --check`, `git diff --cached`, and
  `git status --short`.
- Confirm the diff contains only intended files and no unrelated changes.
- Confirm there are no secrets, credentials, tokens, private keys, personal data,
  generated caches, or unexpected large files.
- Confirm generated research files were refreshed, not hand-edited.
- Compare the diff against every acceptance criterion in the issue.
- Use `Refs #<issue>` for partial work and `Closes #<issue>` only when the pull
  request fully satisfies the issue.
- Leave the branch clean with no uncommitted changes unless you are blocked and
  have explained why.

## Handoff

When finishing, pausing, or becoming blocked, use this format in the final
response. For paused or blocked work, also post it as a concise issue comment if
you have permission.

```text
Status: in progress | blocked | ready for review
Issue:
Branch/PR:
Changed:
Validation:
Blocker:
Next:
```

Do not mark work complete unless the acceptance criteria are met, validation has
been run and reported, and the pull request is ready for human review.

## Repository map

- `paper/` — paper and thesis workspace.
- `experiments/` — experiment registry, protocols, and configs.
- `results/` — paper-ready results.
- `artifacts/` — reproduction bundles and evidence artifacts.
- `replication/` — prior-paper replication catalog, protocols, and small
  comparison outputs.
- `research/` — research corpus, conventions, sources, generated gap and
  comparison documents, and validation scripts.
- `research/archive/` — historical material; do not edit unless the issue is an
  explicit archival task.
- `README.md`, `ROADMAP.md`, `BRANCHING.md`, and `AGENTS.md` — shared project
  guides.

See the directory `README.md` files for artifact-specific rules. Link to them
instead of duplicating their content here.

## Generated files and the research corpus

Never hand-edit these generated files:

- `research/COMPARISON.md`
- `research/GAPS.md`
- `research/comparison.json`

Edit sources such as `research/papers/`, `research/notes/`,
`research/curated_gaps.yaml`, `research/schema.json`, templates, and scripts,
then regenerate and verify with `render.py --check`.

Additional rules:

- Replace `todo-` placeholder IDs when the real source is known. Do not cite
  placeholder IDs in the paper.
- Preserve deterministic output and do not reorder unrelated entries.
- When the schema changes, update templates, conventions, validator, renderer,
  guidance, and generated files in the same pull request.
- Use stable, repository-consistent IDs and follow `research/CONVENTIONS.md`.
- Do not add unsourced gaps, fabricated edges, or invented paper metadata.

## Research and paper integrity

- Use only verified sources. Do not invent citations, quotes, DOIs, links,
  results, or experiment outcomes.
- Every paper claim must trace to a result in `results/` and an experiment ID in
  `experiments/`. Regenerate tables and figures from data; do not hand-copy
  metrics into paper text.
- Do not expose hidden ground truth to the hunter or include it in prompts.
  Do not tune on the test set.
- Report negative and failed results. Do not hide inconvenient outcomes.
- Do not submit, publish, or externally upload the paper, results, or artifacts
  without explicit approval.
- Do not use real telemetry, personal data, credentials, or cloud resources
  without approval. Use synthetic or approved lab data for tests.
- Do not run paid model/API calls or full experiment sweeps without approval.
  Record model names, versions, seeds, prompts, configs, cost, latency, and data
  split for every experiment.
- Register experiments before citing them. Keep accepted artifact bundles
  immutable; create a new bundle when rerunning.
- Do not commit large raw traces or restricted datasets; use manifests or
  approved artifact storage instead.

## Shared files

Treat these as shared and coordinate before editing them outside your issue's
scope:

- `README.md`
- `ROADMAP.md`
- `BRANCHING.md`
- `AGENTS.md`
- `research/schema.json`
- `research/CONVENTIONS.md`
- `research/requirements.txt`
- `research/templates/`
- `.github/workflows/`
- `shell.nix`

If a shared-file change is required, explain why in the issue or pull request and
avoid changing another member's work without agreement.

## Stop and ask

Stop and ask for clarification when:

- ownership, issue scope, or acceptance criteria are unclear;
- a change crosses member tracks or requires a shared-file edit;
- a new dependency, license, dataset, external service, or credential is needed;
- real data, paid calls, or large experiment sweeps are required;
- validation cannot run or a CI failure is not understood;
- a destructive git operation seems necessary;
- hidden ground truth would be exposed or the evaluation protocol would change
  after results exist;
- an external publication, upload, or submission is requested;
- a large file or artifact might be committed;
- a merge, label change, assignment change, or settings change is needed.

## Git and CI guardrails

Do not run `git clean`, `git reset --hard`, `git checkout --` on user changes,
`git stash`/`git stash drop` on user work, force-push, rewrite history, or use
interactive git commands.

Do not bypass hooks or CI. Do not modify workflows to skip checks. Do not merge
pull requests, delete branches, create releases or tags, approve/dismiss reviews,
or change repository settings, labels, assignees, or milestones.

## Pull requests

- Open pull requests against `main` from the feature branch.
- Use a concise title matching repository style.
- Use this body structure:
  - Summary
  - Changes
  - Validation
  - Risks and follow-ups
  - Refs/Closes
- Link the issue. Use `Refs` for partial work and `Closes` only when complete.
- If there is no issue, explain the traceability in the pull request body.
- Leave merging and branch deletion to a human.
- Do not mark a pull request ready for review or request reviewers unless the
  task asks for it.

## Pull request reviews

- Write reviews as a human engineer would, not as a generated checklist: lead
  with the main finding or decision, use direct concise prose, and cite exact
  files, lines, commits, or checks.
- State what you verified at the current head, whether earlier blockers are
  resolved, and separate blocking findings from optional suggestions.
- Avoid stock praise, filler, repeated summaries, heavy heading or bullet
  walls, emojis, and robotic phrasing unless they add clarity.
- Ask direct questions when intent is unclear. Do not invent findings or imply
  approval, dismissal, or merge.

## Reports

Whenever the user asks for a report (including status, supervisor, research, or
analysis reports), put a prerequisite-concepts section before the report's main
content.

- List every concept the reader must understand to follow the report, in
  dependency order. For each concept, give a concise definition and cite a
  verified source: a repository file, paper, official documentation, or
  standard.
- Link internal LBATH concepts to the defining repository file. Every concept
  used in the report body must be defined and cited in the prerequisite section.
- If a required concept has no verified source, mark it explicitly as
  internal/unverified and flag it for review instead of inventing a citation.

## Maintenance

Update `AGENTS.md` when validation commands, ownership, artifact conventions, or
shared files change. Treat it as a shared file: keep changes small, link to
canonical documents instead of duplicating them, and do not edit it unless the
task is to update agent guidance.
