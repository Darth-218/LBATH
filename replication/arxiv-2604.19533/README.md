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
model-backed hunts on the full 26-campaign dataset; the bundled sample smoke
tests are not a substitute and no public recorded hunt replay was found.

The preregistered protocol is
[`experiments/cyber-defense-campaigns/protocol.yaml`](experiments/cyber-defense-campaigns/protocol.yaml);
the reproducible status check is:

```sh
python3 replication/arxiv-2604.19533/experiments/cyber-defense-campaigns/run.py
```

It writes
[`experiments/cyber-defense-campaigns/results/status.json`](experiments/cyber-defense-campaigns/results/status.json).
