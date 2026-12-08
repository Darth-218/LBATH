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
  referenced paths, and that every machine-readable result names a registered
  experiment.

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
Every experiment ID referenced by a manifest must exist in this registry.
