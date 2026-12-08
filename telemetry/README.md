# Cross-platform telemetry, evidence and retrieval

The path for [#8](https://github.com/Darth-218/LBATH/issues/8) through
[#11](https://github.com/Darth-218/LBATH/issues/11) is **collector → evidence
store → scoped read tool → retriever**. The hunter receives observation codes
and citable handles. The [evidence contract](../paper/evidence-contract.md)
governs native IDs, grants, raw inspection and evaluator IDs.

## Collector mapping (#8)

The [four synthetic JSON records](tests/fixtures/sources.jsonl) deliberately
share `evt-42`. Supply the organization, incident, concrete partition,
adapter and collector identity from trusted configuration. Feed the exact
record bytes to `Store.ingest(source, native_id, raw)`. The adapter compares
the locator in the bytes with the collector's locator. For OpenSearch, the
source of record is the **indexed Wazuh hit**; this is not a claim to have
retained an original EVTX file.

| Input boundary | Concrete index and native ID | Event clock and observation mapping |
| --- | --- | --- |
| Wazuh Sysmon alert returned by OpenSearch | Hit `_index` and `_id`. Windows `eventRecordID` remains in raw evidence. | `_source.data.win.system.systemTime`; require the Sysmon provider. Event 1 → `process.start`, 3 → `network.connect`, 5 → `process.end`. |
| Wazuh Linux auditd alert returned by OpenSearch | Same hit fields. The [Wazuh 4.12 decoder](https://github.com/wazuh/wazuh/blob/v4.12.0/ruleset/decoders/0040-auditd_decoders.xml) puts the **serial** in `data.audit.id`. | Use the epoch in the leading `type=… msg=audit(epoch:serial):` kernel header of `_source.full_log`; match the decoded type and serial. `USER_AUTH` with `res=failed/success` → `auth.login_failed/success`. A [grouped `SYSCALL` with `audit.execve.a0`](tests/fixtures/wazuh-exec.json), or decoded `EXECVE`, maps to `process.exec`. |
| AWS CloudTrail management API record | Registered trail partition and `eventID`. Supply one unmodified record at a time. | For `AwsApiCall`, require `eventCategory=Management` or `managementEvent=true`; reject any conflicting or non-management marker. Use `eventTime`; `readOnly=true/false` → `cloud.api_read/write`; missing flag → `cloud.api_call`. |
| Zeek `conn.log` JSON line | Registered **sensor/log partition** and `uid`; `_path`, when present, must be `conn`. | Unix `ts` including fractional seconds → `network.flow`; preserve finite nonnegative `duration` if present. |

[`TELEMETRY-v1`](normalized.schema.json) is the protected normalized record:
`schema_version`, `source_index`, native `event_id`, `family`, `code`, UTC
`timestamp` (microseconds) and nullable `duration_seconds`. Its external schema
reference is the local EVIDENCE-v1 schema. Unknown event types, missing IDs,
locator disagreement and naive clocks do not become observations. A registered
collector with a known locator still retains the raw delivery on decode failure.
Hostnames, users, IPs, command lines and arbitrary log text stay in the raw
layer. This version omits optional entity tokens; it needs no identity vault.

For Linux, the Wazuh alert receipt timestamp is not a substitute for the kernel
clock. If the full log is absent, older captures are supported only when the
decoded ID itself contains `epoch:serial`. For `USER_AUTH`, use the terminal
`res` in the audit message or the decoded `audit.res`; reject disagreement.
Older unclassified CloudTrail records require `Source(..., management_only=True)`
on a collector partition independently known to contain only management events.
This registration never overrides an explicit Data event.

**Short-lived activity.** Use `event_window(anchor, duration_seconds)` in
event time, centered on the analyst's cue. Start with 10 seconds for a known
duration of at most 5 s; use 60 s for longer or unknown durations. A linked
observation may justify doubling the width each time, at most four times and
never past 600 s. The caller decides whether it has that link; the search
records the actual window. Searches include the start and exclude the end,
testing a flow's start time. This is query sizing, not authority to extend a
monitor or containment action.

## Store and read boundary (#9, #10)

The [SQLite store](store.py) is for a trusted host process. Register each
collector against its own org, incident and allowed partition. Keep the
database and its journal in a restricted directory. A registered source is a
host capability; it is never constructed from tool arguments. The caller
supplies a current-grant lookup from its authority service: a request
dictionary, even one naming an analyst, cannot authorize itself.

- A raw delivery commits before decoding. A normalized record and its first
  summary commit together. An exact retry preserves the handles and original
  custody entries. For OpenSearch, the first hit remains the byte-for-byte
  capture: a change in top-level search decorations such as `_score`, `sort`
  or `highlight` does not create another record. `_source`, `_index`, `_id`
  and document/version metadata must still match. A conflict never overwrites
  the capture. CloudTrail and Zeek retries require the same bytes.
  `append_summary` appends a separately identified derived claim.
- Custody retains the layer, parent handle, producer, UTC receipt time, native
  locator and SHA-256 of the exact bytes. A scoped `Reader` can inspect live
  custody, including a raw-only failed delivery. Only
  `Store.inspect_raw` on the restricted human channel accepts a purpose-bound
  `evidence.inspect_raw` grant; it records the inspection decision before release.
  File administrators remain inside the trust boundary; these hashes are not an
  external signature or a backup.
- A claim writer needs `finding.append` authority covering its full read grant
  and current access to all cited handles. The store resolves those citations
  and labels the narrative with the **full authority-issued writer scope**:
  it cannot determine which inputs contributed to free text. An omitted
  citation or narrowed request cannot lower that label. A reader needs every
  labeled index and must still resolve every citation. Read grants and append
  grants can both be limited to A for a genuinely A-only writer.
- The hunter entry point is `ReadTools.search(Search(start, end, code, limit))`.
  It has no SQL, URL, free-text predicate, shell or writer parameter. The
  host binds hunt, episode, seed, budget and scope. Index and time filters are
  applied before limiting. Results are newest first with record ID as the
  tie-breaker. Each `Result` carries `status`, observations and a truncation
  flag. These are available to the host on `Result`; the closed EVIDENCE-v1
  `model_message()` carries only handles and codes.

| Tool status | Meaning |
| --- | --- |
| `ok` | Query completed, including an empty result. |
| `invalid_request` | Unknown code, malformed input, nonpositive or >1-hour window, or limit outside 1–50. |
| `denied` | Current grant, scope or one of the requested handles cannot authorize the whole result. |
| `budget_exhausted` | Hunt used its configured allowance (maximum 50 calls). |
| `timeout` / `backend_unavailable` | Authority/storage timed out or the store/audit could not complete. |
| `integrity_error` | A selected record failed verification. |

Only `ok` can carry observations. A reservation and audit entry commit before
lookup; invalid and denied attempts use the same budget. A crash leaves an
`interrupted` reservation rather than a free retry. Restarting or opening a
second worker cannot replenish the budget. Use a SQLite connection per
worker. The restricted audit binds each attempt to its hunt, time, selected
strategy, validated query, decision and released handles.

At hunt creation SQLite stores an ingestion checkpoint with the hunt binding.
Searches, pinned-handle resolution, custody and evaluator records from
`tools.evidence` all use that checkpoint, including after a worker restarts.
An event arriving late with an old **event** timestamp, a later summary, or
normalization of a previously raw-only delivery cannot enter the earlier
export. Grants are still checked at read time. To give two strategies the
same starting evidence, call `reader.snapshot()` **once before either hunt**
and pass that view to both. Use a new hunt for later arrivals.

Opening a pre-checkpoint database assigns sequence numbers to existing records
without changing their bytes or handles. The original grant and cutoff cannot
be reconstructed from a citation list or a receipt timestamp: pre-upgrade
findings without a scope label stay restricted, and pre-upgrade hunts cannot
be resumed or exported as if they had a checkpoint. Migration preserves old
normalizations; it does not certify older CloudTrail classifications. For the
pilot, ingest the approved records with the current registration into a fresh
store. Previously frozen bundles retain their original evidence.

**Latency and availability.** Indexed local lookups avoid a remote call per
cue, but the collector can lag. An empty result is not proof the source was
healthy. SQLite serializes writers; lock waits are bounded at two seconds
per connection operation, not an end-to-end SLA. Grant checks, verification
of parent bytes, and durable audit add latency. The store and current-grant
provider are single points of failure. Their failure withholds the result;
there is no unscoped fallback. The E023 timings are in-memory replay timings,
not live Wazuh/OpenSearch/Zeek service measurements.

## Retrieval and testing (#11, #23)

Depend on [`Retriever.retrieve(Search) -> Result`](retrieval.py) in a hunter.
The host selects `retriever("active-query-first", tools)` for an event-time
pivot, or `retriever("fixed-rag", tools, fixed_ids)` for fixed pre-rollout
evidence. `pin_context(tools.evidence, selection)` prepares that bounded list without
looking at a cue or its answer. Each delivery revalidates the pinned handles
and their parents against current permissions, even when the requested limit
is smaller. Neither backend forwards input text or stored narratives.

Use `freeze_evidence(tools.evidence, incident_id)` and
`freeze_retrieval(tools, episode_id, seed)` with PR #40. An unpinned reader
cannot be used to export historical evidence. The evaluator gets stable event keys and
record handles; only the restricted store retains native locators. The trace
includes the validated query text and the IDs actually released, in call
order. Ordinary tool calls are audited separately from retrieval calls.
If any attempt contained invalid arguments that had to be redacted, the
restricted audit retains `<invalid>`. Export raises `UnverifiedTraceError`:
the pinned evaluator cannot represent a partially verified trace. Record the
run as unverified; substituting an empty trace would give a false clean check.
See the [registered ablation](../experiments/E023-telemetry-transfer/README.md)
and [transfer table and go/no-go report](../results/E023-telemetry-transfer.md)
for the measured mode decision. The [E123 pilot protocol](../experiments/E123-real-telemetry-transfer/README.md)
specifies independent episodes, production workload measurements and admission criteria for #23.

Run the combined checks from the repository root (Python 3.10+ and
[`research/requirements.txt`](../research/requirements.txt)). Use PR #40's
pinned public evaluator until it lands on `main`; if the commit is absent,
fetch `refs/pull/40/head` from `origin` first:

```sh
eval_dir=$(mktemp -d)
git archive 96fbedf95549800dd997da7c79e8177425b4faf3 evaluation | tar -x -C "$eval_dir"
bash telemetry/check.sh "$eval_dir/evaluation"
```

This runs the #7 checks, adapter/store/tool tests, evaluator handoffs, and the
Markdown link check. The current replay (generator v2) compares per-cue
behavior and all eight metric rows against E023, while allowing the adapter
code and collector fixtures to evolve.

For exact historical reproduction, run the **original** generator, fixtures
and hash checks in a separate directory. The [M2 telemetry workflow](../.github/workflows/m2-telemetry.yml)
runs both checks and compares the checked-in E023 protocol, bundle and results
to their published versions.

```sh
baseline=$(mktemp -d)
git archive 75d06c22b3ea883bab03b9060ca7c07b72c93e61 | tar -x -C "$baseline"
(cd "$baseline" && python3 -B -m unittest -v telemetry.tests.test_replay)
```
