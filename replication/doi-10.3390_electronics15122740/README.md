# Agentic IoT security (Electronics 2026)

This pilot replicates the deterministic stub sanity check from the companion
scaffold for [*Agentic AI and Large Language Models for Autonomous IoT
Cybersecurity*](https://doi.org/10.3390/electronics15122740).

## Pinned source

- Repository: <https://github.com/vnageshwaran-de/agentic-iot-security>
- Commit: `99203687811e7d0434dbf8082abdd36324879d19`
- License: MIT (upstream `LICENSE` at the pinned commit)
- Corpus entry: [`research/papers/doi-10.3390_electronics15122740.yaml`](../../research/papers/doi-10.3390_electronics15122740.yaml)

## Result

Run from the repository root:

```sh
python3 replication/doi-10.3390_electronics15122740/experiments/iot-synthetic-stub/replicate.py
```

The script reproduces the upstream 5,000-row seed-7 deterministic stub run
without network access or model calls:

| Metric | Paper | Replication |
| --- | --- | --- |
| Accuracy | 0.78 | 0.7834 |
| Binary attack-vs-benign F1 | 0.83 | 0.8333 |
| 7-way macro F1 | not reported | 0.5437 |

The machine-readable result and comparison are in
[`experiments/iot-synthetic-stub/results/summary.json`](experiments/iot-synthetic-stub/results/summary.json);
the preregistered protocol is
[`experiments/iot-synthetic-stub/protocol.yaml`](experiments/iot-synthetic-stub/protocol.yaml).

## Scope and limitations

This is a harness sanity check, not LLM detection capability evidence. The
original paper labels its stub validation illustrative, and the stub contains no
language model. The real Edge-IIoTset negative-control transfer was not run
because the public real-data sample is not committed here; latency is not
reported because wall-clock timing is environment-dependent. The local script
reimplements the pinned generator and heuristic with only the Python standard
library.
