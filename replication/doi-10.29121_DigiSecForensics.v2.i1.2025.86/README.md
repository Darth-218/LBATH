# CyberAgentX (Journal of Digital Security and Forensics 2025)

This work is **not replicable**. It reports empirical threat-hunting and
adaptive-defense claims, but publishes no code, prompts, model configuration,
artifacts, or reproducible data path, and does not show that its two evaluation
datasets are available.

## Source

- Paper: <https://doi.org/10.29121/DigiSecForensics.v2.i1.2025.86>
- Corpus entry: [`research/papers/doi-10.29121_DigiSecForensics.v2.i1.2025.86.yaml`](../../research/papers/doi-10.29121_DigiSecForensics.v2.i1.2025.86.yaml)
- Reported claims (corpus locators):
  - F1 `0.93` / AUC `0.98` versus XGBoost `0.77` (Table 1, via
    `evaluation.reported_results`).
  - MTTR reduced from `45.1` to `7.8` minutes.
  - Containment by ATT&CK phase `97/89/91/88%` versus baseline SOAR
    `68/51/39/42%` (Table 2, via `evaluation.reported_results`).
  - Analyst trust `72%`.

## Missing resources

- No prompts, code, configuration, or artifacts are published.
- ETD-2024 (2.4M labeled events, 150 orgs) and SAPT-2024 (500 campaigns, 50
  virtual environments) are named but not shown to be available.
- The LLM, GAT/transformer, RL policy, and SOAR integration model versions and
  settings are unspecified or black-box.
- No split, seed, query/turn/token/cost budget, or human-trust study protocol is
  published.

## Disposition

- `cyberagentx-etd-sapt` — **not-replicable**. No protocol or run is created;
  the catalog entry remains `not-replicable`.

## Relevance to LBATH

The paper motivates explicit authority limits, human approval, and trust
measurement, but its numbers are literature evidence only. It cannot support a
B0/B1 claim or a design justification beyond problem framing; LBATH's own
authority policy comes from #6, not from this unreplicated paper.
