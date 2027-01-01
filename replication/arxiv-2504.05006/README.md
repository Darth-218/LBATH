# Fine-tuned DApp vulnerability detector (arXiv:2504.05006)

This work is **protocol-only**. No public code link is recorded in the corpus
and the Solidity/DApp dataset, fine-tuning compute, and evaluation splits are
not pinned, so no run or comparison is claimed.

## Source

- Paper: <https://arxiv.org/abs/2504.05006>
- Corpus entry: [`research/papers/arxiv-2504.05006.yaml`](../../research/papers/arxiv-2504.05006.yaml)
- Upstream code: unavailable; the corpus records no repository link, commit, or
  license.
- Reported claims: Llama3 FFT-ROS precision `0.84`, recall `0.79`, F1 `0.83`;
  Qwen2 FFT-ROS precision `0.85`, recall `0.80`, F1 `0.82`; prompt-only Qwen2
  F1 `0.20`; token-price-manipulation Llama3 FFT precision `0.97`, recall
  `0.68`.

## Disposition

- `dapp-contract-vulnerability` — **protocol-ready / protocol-only**
  ([protocol](experiments/dapp-contract-vulnerability/protocol.yaml)).
- `dapp-token-price-manipulation` — **protocol-ready / protocol-only** rare-class
  subset ([protocol](experiments/dapp-token-price-manipulation/protocol.yaml)).

## Missing resources

- No implementation, prompts, role templates, or fine-tuning scripts are linked
  from the corpus.
- The 215-project/4,998-contract DApp corpus and the 23 vulnerable
  token-price-manipulation contracts are described in the paper but not pinned
  as downloadable artifacts; no raw dataset was fetched.
- Llama3-8B/Qwen2-7B full-parameter fine-tuning and LoRA compute plus an
  approved training/evaluation environment are unavailable; no paid calls were
  made.
- Project-level train/test splits, random seeds, epochs, and budget details are
  not recorded in the corpus and must be fixed before an approved run.

## Relevance to LBATH

This is an out-of-domain Solidity vulnerability benchmark. It does not support
transfer to operating-system/network/SOC telemetry or a claim that LBATH should
fine-tune a model; it reinforces keeping model selection separate from the B0/B1
harness (#59/#24) and reporting domain limits explicitly.
