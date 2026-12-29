# Experiment registry

Each experiment gets a stable ID of the form `E###-short-name`. The registry
records the research question, hypothesis, configuration, dataset version,
seeds, model versions, command, output paths, and decision.

A run is reproducible only if its configuration and artifacts are registered
before results are cited in the paper. Config drift invalidates the experiment:
a changed configuration means a new ID.

## Registry

- [`registry.yaml`](registry.yaml) — the registry itself (machine-readable).
- [`registry.schema.json`](registry.schema.json) — its schema.
- [`validate_registry.py`](validate_registry.py) — validates the registry, its
  referenced paths, reproduction manifests, and machine-readable results.

Completed and fixture entries must record provenance in the registry:

- `config` — concrete configuration object (not null or empty)
- `command` — non-empty command that reruns the experiment
- `seeds` — non-empty list of seeds
- `model_version` — model name and version, or `null` when no model is used
- `prompts` — prompt file paths; empty when no model is used
- `traces` — trace or run-record paths
- `outputs` and `artifacts` — non-empty lists of repository-relative paths
- `decision` — non-empty decision text

Every declared `inputs`, `outputs`, `artifacts`, `prompts` and `traces` path
must exist for completed and fixture entries. Planned and registered entries
may record `null` provenance until the run starts.

```sh
python experiments/validate_registry.py
# or
bash scripts/check.sh experiments
```

## Result contract

Paper-ready outputs live under `results/` (see `results/README.md`). Every
table or figure in `paper/` must name the experiment ID it came from, and every
`results/*.json` must carry an `experiment` field matching an entry here.

## Clean-checkout reproduction

See `reproduce/README.md` for the reproduction command and the manifest format.
Every experiment ID referenced under `reproduce/manifests/` must exist in this
registry. Fixture manifests use a `status: fixture` entry (for example
`E900-evaluator-fixture`); they are registered, not excluded.
