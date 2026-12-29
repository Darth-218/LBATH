# ExCyTIn-Bench (arXiv:2507.14201)

This pilot is **blocked / protocol-only** because the required MySQL fixture,
container runtime, and model backend are unavailable offline.

## Pinned source

- Repository: <https://github.com/microsoft/SecRL>
- Commit: `a1b234f7a846133f08b7b5e1614c5c63b96f3b5c`
- License: MIT
- Corpus entry: [`research/papers/arxiv-2507.14201.yaml`](../../research/papers/arxiv-2507.14201.yaml)

The corpus records `https://github.com/microsoft/ExCyTIn-Bench`, which returned
`Repository not found` via `git ls-remote` on 2026-12-29. The paper's
proceedings record points to `microsoft/SecRL`, whose HEAD was pinned for this
probe.

## Blocked reason

The upstream README requires downloading `data_anonymized.tar.gz` from Hugging
Face (about 10 GB), creating eight MySQL 9.0 Docker containers, and configuring
model API keys before running the baseline. The paper's reported 0.606 average
reward and r=0.86 query-success/reward correlation therefore could not be
replicated offline; no substitute result was fabricated.

The preregistered protocol is
[`experiments/excytin-bench-test/protocol.yaml`](experiments/excytin-bench-test/protocol.yaml);
the reproducible status check is:

```sh
python3 replication/arxiv-2507.14201/experiments/excytin-bench-test/run.py
```

It writes
[`experiments/excytin-bench-test/results/status.json`](experiments/excytin-bench-test/results/status.json).
