# Splunk SOC triage (arXiv:2603.23966)

This work is **protocol-only**. The BOTS subset admits a preregistered protocol;
the custom simulated corpus and original pipeline do not, so no numerical
replication result is claimed.

## Source

- Paper: <https://arxiv.org/abs/2603.23966>
- Corpus entry: [`research/papers/arxiv-2603.23966.yaml`](../../research/papers/arxiv-2603.23966.yaml)
- Upstream code: no repository link is recorded in the research corpus; no
  upstream commit or license could be pinned.
- Reported BOTS claim: mode B F1 `0.861`, recall `0.873`.
- Reported simulated-corpus claim: mode D precision `0.926`, recall `0.696`,
  F1 `0.795`, regret `1.358`, with about `63-65%` fewer events forwarded to the
  LLM.

## Disposition

- `splunk-bots-subset` — **protocol-ready / protocol-only**. The public BOTS
  subset is the feasible subset to reproduce first. The preregistered protocol
  is [`experiments/splunk-bots-subset/protocol.yaml`](experiments/splunk-bots-subset/protocol.yaml).
- `splunk-simulated-corpus` — **blocked**. The custom 300k-instance simulated
  corpus and original DRL/autoencoder/LLM pipeline are unavailable; no protocol
  or run is claimed for this experiment.

## Missing resources

- No public implementation, prompts, SPL configuration, or hyperparameter
  files are linked from the corpus.
- Splunk Enterprise/Universal Forwarder, Suricata, CrewAI, and the original
  ChatGPT API configuration are unavailable in the offline workspace.
- The trained autoencoder and PPO triage-policy artifacts, the custom simulated
  corpus, and the paper's split/seed/budget details are not published in the
  corpus.
- Model-backed execution is gated by the provider-neutral backend (#59) and
  requires approval; no paid calls were made.

## Relevance to LBATH

The paper's staged funnel is a design reference for budgeted triage and
escalation, not evidence that LBATH should add a DRL gate. Its reported numbers
are literature evidence only and cannot be used as LBATH baseline or result
values.
