# Prior-research replication

This directory records attempts to replicate experiments reported by papers in
[`research/papers/`](../research/papers/). It is separate from
[`reproduce/`](../reproduce/README.md), which verifies LBATH's own published
runs, and from [`experiments/`](../experiments/README.md), which is the registry
for LBATH experiment IDs.

The catalog covers every paper in the research corpus. Surveys and architecture
proposals are kept with explicit `not-replicable` entries so omissions are
visible rather than silently dropped.

## Replication tiers

| Tier | Meaning |
| --- | --- |
| `direct` | Upstream code and data are public and the original experiment can be run against them with approved local resources. |
| `protocol-only` | One or more original resources are unavailable or gated (code, dataset, model, or compute); replicate the protocol/metrics on the closest available data and record every deviation. |
| `not-replicable` | No original experiment is reported, or the paper provides too few artifacts to reconstruct one. Record the rationale; do not invent results. |

Catalog and experiment statuses are `cataloged`, `protocol-ready`, `in-progress`,
`partial`, `replicated`, `blocked`, or `not-replicable`. A paper whose feasibility
is `not-replicable` must also have status `not-replicable`.

## Layout

```text
replication/
  README.md
  schema.json
  catalog.yaml
  templates/
    protocol.yaml
  scripts/
    validate.py
    test_validate.py
  <paper-file-stem>/
    README.md
    experiments/<experiment-slug>/
      protocol.yaml
      configs/
      scripts/ or patches/
      results/
```

`<paper-file-stem>` is the filename stem from `research/papers/` (for example
`doi-10.1109_ACCESS.2026.3707573`). Catalog path fields are relative to
`replication/` and begin with that stem. Create a per-paper folder when work
starts; its name must match that stem. Small configs, adapters, patches, fixtures, and
comparison summaries may be committed. Do not commit raw datasets, upstream
clones, model caches, or large traces; pin sources and fetch them through
scripts/manifests. Use `experiments/` and `results/` for paper-ready runs once
the experiment registry from #28 is available.

## Workflow

1. Add or update the paper's entry in [`catalog.yaml`](catalog.yaml), including
   every original experiment/benchmark, reported claim, source locator, required
   resources, and feasibility tier.
2. Create `replication/<paper-file-stem>/` and copy
   [`templates/protocol.yaml`](templates/protocol.yaml) to
   `experiments/<experiment-slug>/protocol.yaml` **before** running.
3. Pin upstream source URL, commit, license, data path/checksum, and any
   approved model profile. Do not download data or run paid model/API calls
   without approval; default to deterministic fake/replay backends.
4. Run the smallest reproducible command. Keep raw outputs out of Git; store
   small comparison outputs and hashes in the experiment folder.
5. Record what matched, what differed, and what could not be checked. Negative
   and failed replications are valid results. Never fabricate a missing number.
6. Update the catalog status/paths and run validation.

## Validation

```sh
nix-shell --run "python replication/scripts/test_validate.py && python replication/scripts/validate.py"
```

Without Nix, install the research dependencies first (`pip install -r
research/requirements.txt`) and run the same Python commands. `bash
scripts/check.sh replication` wraps both paths.

## Initial replication sequence

1. [#64](https://github.com/Darth-218/LBATH/issues/64) — catalog, schema,
   template, validation scaffold.
2. [#65](https://github.com/Darth-218/LBATH/issues/65) — offline/public-code
   replication pilots.
3. [#66](https://github.com/Darth-218/LBATH/issues/66) — protocol-only and
   not-replicable records plus B0/B1 and paper mapping.

## Pilot status

| Paper | Experiment | Status | Evidence |
| --- | --- | --- | --- |
| [Agentic IoT security](doi-10.3390_electronics15122740/README.md) | `iot-synthetic-stub` | replicated offline | [summary.json](doi-10.3390_electronics15122740/experiments/iot-synthetic-stub/results/summary.json) |
| [GenDFIR](arxiv-2409.02572/README.md) | `gendfir-synthetic-timelines` | blocked / protocol-only | [status.json](arxiv-2409.02572/experiments/gendfir-synthetic-timelines/results/status.json) |
| [Cyber Defense Benchmark](arxiv-2604.19533/README.md) | `cyber-defense-campaigns` | blocked / protocol-only | [status.json](arxiv-2604.19533/experiments/cyber-defense-campaigns/results/status.json) |
| [ExCyTIn-Bench](arxiv-2507.14201/README.md) | `excytin-bench-test` | blocked / protocol-only | [status.json](arxiv-2507.14201/experiments/excytin-bench-test/results/status.json) |

Blocked pilots record the exact missing resources and reported paper values;
none substitutes a smoke test or fabricated result for an original claim.

## Protocol-only and not-replicable records

The remaining empirical papers from #66 have one of these explicit records:

| Paper | Disposition | Record |
| --- | --- | --- |
| Splunk SOC triage (`arxiv-2603.23966`) | BOTS subset protocol-ready; custom simulated corpus blocked | [README](arxiv-2603.23966/README.md), [BOTS protocol](arxiv-2603.23966/experiments/splunk-bots-subset/protocol.yaml) |
| Fine-tuned DApp detector (`arxiv-2504.05006`) | Protocol-only; missing code, pinned data, and fine-tuning compute | [README](arxiv-2504.05006/README.md), [main protocol](arxiv-2504.05006/experiments/dapp-contract-vulnerability/protocol.yaml), [subset protocol](arxiv-2504.05006/experiments/dapp-token-price-manipulation/protocol.yaml) |
| Multi-Agent LLM Threat Correlation (`todo-ieee-access-2025-3602681`) | Protocol-ready on public datasets; synthetic data and model stack unavailable | [README](todo-ieee-access-2025-3602681/README.md), [protocol](todo-ieee-access-2025-3602681/experiments/multiagent-threat-correlation/protocol.yaml) |
| CyberAgentX (`doi-10.29121/DigiSecForensics.v2.i1.2025.86`) | Not replicable; no code, prompts, artifacts, or demonstrated data access | [README](doi-10.29121_DigiSecForensics.v2.i1.2025.86/README.md) |

The full 17-paper outcome table, limitations, and B0/B1 constraints are in
[`SYNTHESIS.md`](SYNTHESIS.md). Public-code papers that remain model- or
compute-gated (ReAct, Toolformer, Reflexion) are marked `blocked` in the catalog;
surveys and architecture proposals are marked `not-replicable`. No prior value
is an LBATH measurement.
