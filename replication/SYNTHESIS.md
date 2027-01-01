# Replication synthesis (R-35, issue #66)

This synthesis closes the replication disposition for every paper in the
research corpus. Reported values are transcribed from the verified corpus
entries in [`research/papers/`](../research/papers/) and are **literature
evidence only**; none is an LBATH measurement or a paper-ready LBATH result.
Evidence paths point to committed catalog entries, protocols, or pilot outputs.

Where the corpus records a table/section locator it is cited below. Where it
does not, the locator is explicitly marked as corpus-only rather than invented.

## Outcome categories

- **Replicated (claim/experiment):** 1 — `iot-synthetic-stub` deterministic
  stub sanity check (accuracy `0.7834`, binary F1 `0.8333`). This is harness
  validation, not LLM capability evidence.
- **Partially replicated (paper):** 1 — Agentic IoT security: the deterministic
  stub was reproduced; its real Edge-IIoTset transfer and real-model
  prompt-injection claims were not run.
- **Not replicated:** 9 papers — ReAct, Toolformer, Reflexion, DApp detector,
  GenDFIR, ExCyTIn-Bench, Splunk SOC triage, Cyber Defense Benchmark, and
  Multi-Agent LLM Threat Correlation. These are blocked or protocol-ready; no
  numerical result is claimed.
- **Not replicable:** 7 papers — CyberAgentX plus six surveys/architecture
  proposals with no reproducible original experiment.

## Synthesis table

| Paper (corpus ID) | Original claim / metric and locator | Disposition | Evidence path | Confidence / limitations | Relevance to B0/B1 or benchmark selection |
| --- | --- | --- | --- | --- | --- |
| [ReAct](../research/papers/arxiv-2210.03629.yaml) (`arxiv-2210.03629`) | HotPotQA EM `27.4` (ReAct) vs `29.4` (CoT); ALFWorld `71%` vs `45%` (Act); WebShop `40.0` vs `30.1` (Act). Corpus-only locator; no section/table recorded. | Not replicated — blocked (protocol-only) | [Catalog](catalog.yaml) | Public code exists, but no approved LLM/API profile was available and no protocol/run was created in #66. | ReAct is the unguided-loop reference pattern for B0; reported numbers cannot fill B0/B1 baseline rows. |
| [Toolformer](../research/papers/arxiv-2302.04761.yaml) (`arxiv-2302.04761`) | LAMA T-REx `53.5` vs `39.8` (GPT-3); ASDiv `40.4` vs `14.0`. Corpus-only locator; no section/table recorded. | Not replicated — blocked (protocol-only) | [Catalog](catalog.yaml) | Requires a fine-tuned GPT-J-class model, external API datasets, and heavy compute; public code not pinned/run. | Tool-use/fine-tuning is outside B0/B1; reinforces treating model specialization as a separate cost-gated choice (#59/#24). |
| [Reflexion](../research/papers/arxiv-2303.11366.yaml) (`arxiv-2303.11366`) | ALFWorld `130/134` solved; HumanEval `91%` vs `80%` pass@1 (GPT-4 baseline); HotPotQA `+20%` over baseline. Corpus-only locator; no section/table recorded. | Not replicated — blocked (protocol-only) | [Catalog](catalog.yaml) | Depends on LLM APIs and environment setup; no approved model/profile or pinned run. | Reflection/memory motivation only; B1's provenance-carrying memory is not a replication of this paper. |
| [GenDFIR](../research/papers/arxiv-2409.02572.yaml) (`arxiv-2409.02572`) | Accuracy `95.52%`, relevance `94.51%`, exact match `100%`, top-K `100%`, overall `97.51%` (Section 5.3/Table 9 via corpus). | Not replicated — blocked pilot | [Protocol](arxiv-2409.02572/experiments/gendfir-synthetic-timelines/protocol.yaml), [status](arxiv-2409.02572/experiments/gendfir-synthetic-timelines/results/status.json) | Pinned repository is data/report-only: no RAG code, prompts, embedding/model configuration, or judged harness; Llama 3.1 8B + mxbai-embed-large unavailable. | Not a comparable benchmark; motivates preserving the evaluation harness, prompts, and hidden ground truth rather than only reports. |
| [DApp vulnerability detector](../research/papers/arxiv-2504.05006.yaml) (`arxiv-2504.05006`) | Llama3 FFT-ROS precision `0.84`, recall `0.79`, F1 `0.83`; Qwen2 FFT-ROS `0.85/0.80/0.82`; prompt-only Qwen2 F1 `0.20`; token-price subset precision `0.97`, recall `0.68`. Corpus-only locator; no section/table recorded. | Not replicated — protocol-ready | [README](arxiv-2504.05006/README.md), [main protocol](arxiv-2504.05006/experiments/dapp-contract-vulnerability/protocol.yaml), [subset protocol](arxiv-2504.05006/experiments/dapp-token-price-manipulation/protocol.yaml) | No code link, prompts, split, or dataset availability in corpus; Llama3/Qwen2 fine-tuning compute unavailable. Solidity/DApp domain is out of scope for SOC telemetry. | Does not establish transfer to B0/B1 threat hunting; supports keeping model choice separate from the harness and naming domain limits. |
| [ExCyTIn-Bench](../research/papers/arxiv-2507.14201.yaml) (`arxiv-2507.14201`) | Best average reward `0.606` (Claude-Opus-4.5); query-success/reward correlation `r=0.86`. Corpus-only locator; no section/table recorded. | Not replicated — blocked pilot | [Protocol](arxiv-2507.14201/experiments/excytin-bench-test/protocol.yaml), [status](arxiv-2507.14201/experiments/excytin-bench-test/results/status.json) | Corpus URL was 404; replacement `microsoft/SecRL` pinned, but ~10 GB MySQL fixture, Docker/MySQL runtime, and approved model backend are unavailable. | Informs SQL-investigation benchmark and hidden-ground-truth design; its reward numbers are not LBATH evidence. |
| [Splunk SOC triage](../research/papers/arxiv-2603.23966.yaml) (`arxiv-2603.23966`) | BOTS mode B F1 `0.861`, recall `0.873`; custom simulated corpus mode D precision `0.926`, recall `0.696`, F1 `0.795`, regret `1.358`, about `63-65%` fewer events forwarded to LLM. Corpus-only locator; no section/table recorded. | Not replicated — BOTS protocol-ready; custom corpus blocked | [README](arxiv-2603.23966/README.md), [BOTS protocol](arxiv-2603.23966/experiments/splunk-bots-subset/protocol.yaml), [catalog](catalog.yaml) | No code link, Splunk/CrewAI/DRL/autoencoder/ChatGPT stack, custom 300k corpus, or split/budget details. | Design reference for budgeted triage/funneling; not evidence that LBATH needs a DRL gate, and reported values remain literature-only. |
| [Cyber Defense Benchmark](../research/papers/arxiv-2604.19533.yaml) (`arxiv-2604.19533`) | Claude Opus 4.6 Coverage Score `0.55±0.05`, `4.48%±1.40%` malicious flags; no model reached `>=50%` recall on every ATT&CK tactic or completed a hunt (Tables 2 and 5; Sections 8–9 via corpus). | Not replicated — blocked pilot | [Protocol](arxiv-2604.19533/experiments/cyber-defense-campaigns/protocol.yaml), [status](arxiv-2604.19533/experiments/cyber-defense-campaigns/results/status.json) | Full 26-campaign dataset is gated, frontier model APIs are unavailable, and no recorded hunt/replay trace is published; bundled sample smoke tests were not claimed as a pilot result. | Strongest benchmark caution: motivates per-tactic recall, suite separation, interval reporting, and honest negative results; never imported as LBATH measurements. |
| [Organization-scoped LLM runtime](../research/papers/arxiv-2605.30604.yaml) (`arxiv-2605.30604`) | No executed empirical result; proposed architecture with a falsifiable evaluation plan. Corpus locator only. | Not replicable — architecture proposal | [Catalog](catalog.yaml) | Reports no experiment or artifacts to replicate. | Frames regulated-operations/runtime scope and provenance concerns; provides no baseline or benchmark evidence. |
| [LLM vulnerability-discovery survey](../research/papers/doi-10.1109_ACCESS.2026.3707573.yaml) (`doi-10.1109/ACCESS.2026.3707573`) | Cross-paper numbers such as NYU CTF Bench 2026 Claude 4.5 Opus `59%`, Gemini 3 Pro `52%`, `+9.5` points with Kali tools, and AIxCC findings. Corpus locator only. | Not replicable — tutorial/survey | [Catalog](catalog.yaml) | Synthesizes other papers; reports no new experiment or publishable artifact set. | Related-work context for vulnerability agents; not a threat-hunting benchmark for B0/B1. |
| [CyberAgentX](../research/papers/doi-10.29121_DigiSecForensics.v2.i1.2025.86.yaml) (`doi-10.29121/DigiSecForensics.v2.i1.2025.86`) | F1 `0.93`/AUC `0.98` vs XGBoost `0.77` (Table 1); MTTR `45.1` to `7.8` minutes; containment by ATT&CK phase `97/89/91/88%` vs SOAR `68/51/39/42%` (Table 2); analyst trust `72%`. | Not replicable — empirical without artifacts | [README](doi-10.29121_DigiSecForensics.v2.i1.2025.86/README.md), [catalog](catalog.yaml) | No prompts, code, artifacts, model configuration, splits, or demonstrated data access for ETD-2024/SAPT-2024; black-box decision path. | Motivates human approval, authority limits, and trust measurement; cannot justify B0/B1 claims (LBATH authority comes from #6). |
| [Agentic IoT security](../research/papers/doi-10.3390_electronics15122740.yaml) (`doi-10.3390/electronics15122740`) | Deterministic stub accuracy `0.78` / F1 `0.83`; real Edge-IIoTset negative-control transfer `0.06`; real-model prompt-injection evaluation deferred (Sections 2.4, 6, 10.3 via corpus). | Partially replicated — deterministic stub only | [Protocol](doi-10.3390_electronics15122740/experiments/iot-synthetic-stub/protocol.yaml), [summary](doi-10.3390_electronics15122740/experiments/iot-synthetic-stub/results/summary.json) | Replicated `0.7834` accuracy and `0.8333` binary F1 on a no-LLM stub; not LLM capability evidence. Real sample transfer and real-model probes were not run. | Confirms offline harness mechanics; transfer drop is literature-only caution for RQ5 realism and benchmark-to-reality claims. |
| [LLM threat-hunting review](../research/papers/doi-10.4114_intartif.vol29iss78pp59-83.yaml) (`doi-10.4114/intartif.vol29iss78pp59-83`) | Cross-study synthesis ranges (Table 4), e.g. binary classification AUC `0.90-0.97`, F1 `0.85-0.94`; TTP precision `0.75-0.88`, recall `0.68-0.82`. | Not replicable — systematic review | [Catalog](catalog.yaml) | Reports no implementation or experiment of its own; numbers span heterogeneous studies. | Literature taxonomy and evaluation-metric context only; not comparable measurements. |
| [Agentic Reasoning survey](../research/papers/todo-agentic-reasoning.yaml) (`todo-agentic-reasoning`) | Survey synthesizing agentic reasoning methods; no original benchmark result. Corpus locator only. | Not replicable — survey | [Catalog](catalog.yaml) | No empirical validation or reproducible experiment. | Related-work background for reasoning/agent taxonomy; no baseline evidence. |
| [Multi-Agent LLM Threat Correlation](../research/papers/todo-ieee-access-2025-3602681.yaml) (`todo-ieee-access-2025-3602681`) | Detection accuracy `93.6%`; multi-agent correlation accuracy `87%`; FPR reduction `41.3%`. Corpus-only locator; no section/table recorded. | Not replicated — protocol-ready | [README](todo-ieee-access-2025-3602681/README.md), [protocol](todo-ieee-access-2025-3602681/experiments/multiagent-threat-correlation/protocol.yaml) | No code, prompts, tool configuration, or seeds/splits/budgets; synthetic validation data not fully public; LLaMA 3.3-70B/Groq and tool stack unavailable. Public SpamAssassin/CIC-IDS 2017 define only a subset. | Motivates RQ3 role-separated orchestration and cross-source correlation; cannot supply B0/B1 comparison numbers. |
| [LLM NIDS survey](../research/papers/todo-llm-nids-survey.yaml) (`todo-llm-nids-survey`) | Survey of LLM-based NIDS implementations; reports qualitative enhancement claims rather than a new experiment. Corpus locator only. | Not replicable — survey | [Catalog](catalog.yaml) | No original experiment or reproducible artifact. | Background on NIDS framing; not a benchmark result. |
| [Vulnerability-detection survey](../research/papers/todo-vuln-detect-survey.yaml) (`todo-vuln-detect-survey`) | Survey of 58 studies; C/C++ dominates and decoder-only models are `67.1%` of usage. Corpus locator only. | Not replicable — survey | [Catalog](catalog.yaml) | No original experiment or reproducible artifact. | Related-work context for vulnerability detection; not threat-hunting evidence. |

## B0/B1 and benchmark constraints from replication

1. **No prior value becomes an LBATH result.** Every number in the table above
   is literature evidence. B0/B1 claims must trace to a registered experiment ID
   and `results/` output; the frozen experiment IDs in `ROADMAP.md` are
   unchanged by this synthesis.
2. **There is no public, model-free prior benchmark that can replace B0/B1
   evaluation.** The only offline reproduction is a deterministic stub sanity
   check; every model-backed prior claim is blocked by unavailable data, code,
   compute, APIs, or replay traces.
3. **Benchmark selection must preserve suite separation and per-tactic
   reporting.** The Cyber Defense Benchmark operational-bar result (no model
   reached 50% recall on every tactic) and ExCyTIn/GenDFIR artifacts support
   using hidden ground truth, reporting intervals, and avoiding pooled
   headline numbers; they do not supply LBATH pass/fail thresholds.
4. **Protocol elements inform module design, not claims.** ReAct/Reflexion
   motivate the unguided-loop and memory comparisons; the multi-agent paper
   motivates RQ3 role separation; Splunk's funnel motivates budget-aware
   triage; DApp/IoT results caution against assuming domain transfer or a
   need to fine-tune. None establishes a B0/B1 improvement.
5. **Honest non-replication is part of the record.** Blocked and not-replicable
   papers remain visible in [`catalog.yaml`](catalog.yaml) with named missing
   resources; no raw data, paid calls, smoke scores, or invented values were
   added.

## #66 records and validation

- Protocol-only records: [`arxiv-2603.23966`](arxiv-2603.23966/README.md),
  [`arxiv-2504.05006`](arxiv-2504.05006/README.md), and
  [`todo-ieee-access-2025-3602681`](todo-ieee-access-2025-3602681/README.md).
- Not-replicable record:
  [`doi-10.29121_DigiSecForensics.v2.i1.2025.86`](doi-10.29121_DigiSecForensics.v2.i1.2025.86/README.md).
- All 17 corpus papers have a final catalog status; every empirical paper has
  either a committed protocol/result reference or an explicit blocked /
  not-replicable rationale naming the missing resources.
