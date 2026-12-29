# GenDFIR (arXiv:2409.02572)

This pilot was inspected and is **blocked / protocol-only** at the public
upstream commit.

## Pinned source

- Repository: <https://github.com/GenDFIR/GenDFIR>
- Commit: `cadb3b0d8d9da57529f2e134b63f42c8e470b137`
- License: unverified; the upstream repository has no `LICENSE` file at the
  pinned commit.
- Corpus entry: [`research/papers/arxiv-2409.02572.yaml`](../../research/papers/arxiv-2409.02572.yaml)

## Blocked reason

The pinned repository contains the six synthetic scenario descriptions,
knowledge-base PDFs, generated timeline reports, metric CSVs, and two
image-metadata scripts. It does not publish the GenDFIR RAG pipeline, prompt
templates, embedding/model configuration, or a judged evaluation harness.
Reproducing the paper's reported 95.52% accuracy, 94.51% relevance, 100%
exact-match/top-K, and 97.51% overall performance would require
Llama 3.1 8B + mxbai-embed-large and components that are not in the public
artifacts, so no numerical result was produced or fabricated.

The preregistered protocol is
[`experiments/gendfir-synthetic-timelines/protocol.yaml`](experiments/gendfir-synthetic-timelines/protocol.yaml);
the reproducible status check is:

```sh
python3 replication/arxiv-2409.02572/experiments/gendfir-synthetic-timelines/run.py
```

It writes
[`experiments/gendfir-synthetic-timelines/results/status.json`](experiments/gendfir-synthetic-timelines/results/status.json).
