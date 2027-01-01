# Multi-Agent LLM Threat Correlation (IEEE Access 2025)

This work is **protocol-only**. The paper reports empirical claims but no code
link is recorded in the corpus, its synthetic validation scenarios are not fully
public, and its LLaMA/Groq/tool stack is unavailable offline.

## Source

- Paper: <https://ieeexplore.ieee.org/document/3602681/>
- Corpus entry: [`research/papers/todo-ieee-access-2025-3602681.yaml`](../../research/papers/todo-ieee-access-2025-3602681.yaml)
- Upstream code: unavailable; no repository, commit, or license is recorded.
- Reported claims: `93.6%` detection accuracy, `87%` multi-agent correlation
  accuracy, `41.3%` false-positive-rate reduction, and high explanation
  quality.

## Disposition

- `multiagent-threat-correlation` — **protocol-ready / protocol-only**
  ([protocol](experiments/multiagent-threat-correlation/protocol.yaml)).
  Public SpamAssassin and CIC-IDS 2017 data define the closest reusable subset;
  the synthetic phishing/IP/log scenarios remain unavailable.

## Missing resources

- No implementation of the dispatcher, email-verification, log-analyzer,
  IP-range-analyzer, or correlation agents is published in the corpus.
- Prompts, RAG/FAISS index configuration, agent memory setup, and model
  parameters are not published.
- The synthetic phishing emails and simulated IP/log validation data are not
  fully public.
- LLaMA 3.3-70B via Groq API plus Suricata/ELK/Nmap/NVD/tldextract tooling is
  unavailable in the offline workspace; model-backed execution depends on #59
  and requires approval.
- Dataset splits, seeds, and query/turn/cost budgets are not recorded in the
  corpus.

## Relevance to LBATH

The paper motivates testing role-separated orchestration (RQ3) and correlation
across telemetry sources, but its 87% correlation claim cannot be imported as
LBATH evidence. Protocol-only reproduction on public datasets would be a
separate future run, not a replacement for B0/B1 evaluation.
