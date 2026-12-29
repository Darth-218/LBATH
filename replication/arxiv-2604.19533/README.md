# Cyber Defense Benchmark (arXiv:2604.19533)

This pilot is **blocked / protocol-only** because the full benchmark data and
model-backed hunt path are not available offline.

## Pinned source

- Repository: <https://github.com/simbianai/cyber_defense_benchmark>
- Commit: `e8b86d01ccefe338d455e61505ca285943635b27`
- License: MIT (upstream `LICENSE` at the pinned commit)
- Corpus entry: [`research/papers/arxiv-2604.19533.yaml`](../../research/papers/arxiv-2604.19533.yaml)

## Blocked reason

The public repository provides harness/scorer code and a bundled sample
archive, but its README says the full multi-seed benchmark dataset is
distributed separately by the authors and hunts require a LiteLLM provider API
key. The paper's reported Claude Opus 4.6 Coverage Score (0.55 ± 0.05),
malicious-flag rate (4.48% ± 1.40%), and operational-bar findings require
model-backed hunts on the full 26-campaign dataset.

The public sample is a single smoke payload, and the repository's tests
validate the gym/scorer mechanics without API keys
(`tests/test_pipeline.py`); no recorded hunt/replay trace corresponding to the
reported 859 runs is published. Running a deterministic fake/replay backend
against that sample would only exercise harness plumbing and could not produce
a comparison with the reported Coverage Score. It is therefore not claimed as
a pilot run; the experiment is closed as blocked under #65's blocked-experiment
rule, with the missing full dataset, approved model backend, and replay trace
recorded in the protocol and status output.

The preregistered protocol is
[`experiments/cyber-defense-campaigns/protocol.yaml`](experiments/cyber-defense-campaigns/protocol.yaml);
the reproducible status check is:

```sh
python3 replication/arxiv-2604.19533/experiments/cyber-defense-campaigns/run.py
```

It writes
[`experiments/cyber-defense-campaigns/results/status.json`](experiments/cyber-defense-campaigns/results/status.json).
