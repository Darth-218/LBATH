# Pull request review guide

This guide is the canonical review workflow, severity rubric, and review-body
template for LBATH. It applies to human reviewers and agents and supplements
[`AGENTS.md`](AGENTS.md), [`BRANCHING.md`](BRANCHING.md), [`ROADMAP.md`](ROADMAP.md),
and the issue's acceptance criteria. If this guide conflicts with the user or
the repository, stop and ask.

Reviews are advisory. Only a human may approve, merge, dismiss a review, change
repository settings, or delete a branch.

## Core rules

- Review the current head SHA. State the SHA and whether the PR is draft or
  stacked in the review basis.
- Review against the linked issue, acceptance criteria, and repository rules,
  not personal style preferences.
- Check one logical change per PR. Flag unrelated scope instead of silently
  expanding the review.
- Prefer evidence over assertion. Distinguish checks you ran from checks the
  author reported.
- Do not request paid model/API calls, full experiment sweeps, real telemetry, or
  external uploads. Do not expose hidden ground truth.
- Do not bypass hooks or CI, use `--no-verify`, or edit workflows to hide a
  failure.
- Do not edit the author's branch, PR body, title, labels, or assignees. Do not
  push fixes or resolve review threads. Agents must never approve, dismiss a
  review, or merge.
- Agents may submit `COMMENT` or `REQUEST_CHANGES` only when the task explicitly
  asks for a review. Agents must never use `--approve`.
- When ownership, scope, acceptance criteria, dependency order, or validation
  status is unclear, report the blocker or ask instead of guessing.

## Review workflow

### 1. Preflight

Run:

```sh
git status --short --branch
git fetch origin
gh pr view <number> --json number,title,state,author,headRefName,headRefOid,baseRefName,isDraft,mergeable,mergeStateStatus,reviewDecision,body,files
gh pr checks <number>
gh issue view <issue-number>
```

Confirm:

- the PR is open and targets `main`;
- the head SHA you will review;
- the linked issue and every acceptance criterion;
- the author and owning `M1`-`M5` label;
- dependency and merge order, especially for stacked PRs;
- whether existing reviews or open PRs already cover the same work.

Inspect files with `gh pr diff`, `gh pr view --json files`, or a temporary
worktree under `/tmp/opencode`. Do not disturb the user's working tree.

### 2. Review scope and traceability

- Confirm `Refs #N` versus `Closes #N` matches what the PR actually completes.
- Check for unintended changes, generated-file edits, large files, secrets,
  personal data, credentials, or restricted datasets.
- Treat shared files as shared: `README.md`, `ROADMAP.md`, `BRANCHING.md`,
  `AGENTS.md`, `REVIEWING.md`, `research/schema.json`, `research/CONVENTIONS.md`,
  `research/requirements.txt`, `research/templates/`, `.github/workflows/`, and
  `shell.nix`.
- For stacked PRs, review only the delta this PR adds. Do not block on unrelated
  work in its dependencies unless the dependency order makes the PR unsafe.

### 3. Review the changed paths

Use the relevant checklist:

| Path | Check |
| --- | --- |
| Documentation | Links resolve, commands are accurate, scope and ownership are clear. |
| `research/**` | Sources are verified, generated files were rendered not hand-edited, schema and conventions agree. |
| Code | Behavior, edge cases, error handling, tests, lint, types, and inputs are defined. |
| Contracts and schemas | Prose and machine-readable halves agree; negative controls reject invalid instances. |
| `paper/**` and `results/**` | Claims trace to registered experiments and results; no fabricated metrics or citations. |
| `artifacts/**` | Bundles are immutable; reruns create a new bundle; manifests and hashes match. |

Also check that the PR body's validation claims match the actual diff and CI.

### 4. Validate

Run the checks that match the changed paths. Use the commands in
[`AGENTS.md`](AGENTS.md), including:

```sh
bash scripts/check.sh docs
bash scripts/check.sh research
```

For code, run the repository-defined tests, lint, and type checks. For contracts
or schemas, include negative controls that should fail, not only the happy path.
For generated research files, run the renderer and `--check`; never accept a
hand-edited generated file.

Record the exact commands and concise results in the review. If a check cannot
run, report the exact error. Do not claim a check passed if it was not run or if
it was only reported by the author. Docs-only PRs may show no CI checks; run the
local docs check and say that CI did not run.

### 5. Draft findings

Every finding must include:

- severity and ID: `[B1]`, `[N1]`, `[Q1]`, or `[T1]`;
- location: `path:line` or a tight file region;
- observed behavior or gap;
- why it matters;
- the required or optional change;
- supporting evidence or the command that reproduced it.

Keep one finding per issue. Do not bundle unrelated requests. Do not inflate
severity to force a preferred design.

### 6. Submit and re-review

Submit only when the task explicitly asks for it. Use
`gh pr review <number> --request-changes --body-file -` when there is at least
one blocker, otherwise `gh pr review <number> --comment --body-file -`. Never
approve.

For re-reviews:

- fetch the new head SHA and review the delta;
- map previous `B` and `N` IDs to resolved or still open;
- do not repeat resolved findings;
- do not dismiss the previous review; submit a new review and state which
  blockers remain;
- if all blockers are resolved, submit `COMMENT` with "ready for human
  approval", not `APPROVE`.

## Severity and verdict

- **Blocker (`B`)** — violates acceptance criteria, correctness, security,
  integrity, privacy, reproducibility, required validation, ownership, or the
  evidence contract. The PR is not ready until it is fixed or explicitly
  deferred with a follow-up issue and human agreement.
- **Non-blocking (`N`)** — a real issue that is not required for this PR's
  acceptance: test coverage, clarity, maintainability, or a follow-up.
- **Question (`Q`)** — the reviewer cannot determine correctness from the diff
  or evidence. Ask for the missing evidence; do not present it as a blocker.
- **Nit (`T`)** — style or preference. Never block on a nit.

Verdict mapping:

- Any blocker: `REQUEST_CHANGES`.
- No blockers: `COMMENT`, even when non-blocking findings or questions remain.
- Agents never use `APPROVE`.

## Review body template

```markdown
## Review basis

- PR: #<number>
- Head SHA: `<sha>`
- Issue and acceptance criteria: #
- Scope reviewed:
- Stack or dependency order:

## Verdict

`REQUEST_CHANGES` or `COMMENT` (agents never approve)

## Blocking

### [B1] Short title

- Location: `path/to/file:line`
- Observed:
- Impact:
- Required fix:
- Evidence:

## Non-blocking

### [N1] Short title

- Location: `path/to/file:line`
- Observed:
- Impact:
- Suggested change:
- Evidence:

## Questions

### [Q1] Short title

- Need:
- Why it matters:

## Validation performed

- `<command>` -> `<result>`
- `<command>` -> `<result>`
- Not run: `<reason>`

## What is solid

<!-- Optional: one or two concrete strengths, not filler. -->

## Re-review

- Blockers to clear:
- Recommended next step:
```

## Author expectations

Authors make review cheaper by filling the PR template accurately:

- link the issue and use `Refs` or `Closes` correctly;
- name the review focus, especially risky or generated files;
- state dependencies, stacked PRs, and merge order;
- list exact validation commands and results, including checks that did not run;
- disclose generated files, immutable artifacts, and follow-up issues.

Keep PRs small and update the body when scope changes. Do not ask reviewers to
infer validation or dependency order from commit history.
