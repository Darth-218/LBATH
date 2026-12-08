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
locator disagreement and naive clocks do not become observations. For CloudTrail
and Zeek, the native ID is in the bytes; the partition comes from the registered
collector. OpenSearch supplies both the concrete index and native ID in the hit.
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

- Before a delivery can claim a locator, the adapter checks its embedded
  identity. A mismatch, ambiguous JSON or unreadable identity goes to
  collector-only quarantine with the exact bytes, claimed locator, writer,
  receipt time, digest and reason. It has no citable handle and cannot
  preempt a correct delivery. If identity agrees but event decoding fails,
  the verified raw capture remains inspectable. A normalized record and its
  first summary commit together. An exact retry preserves the handles and original
  custody entries. For OpenSearch, the first hit remains the byte-for-byte
  capture: a change in top-level search decorations such as `_score`, `sort`
  or `highlight` does not create another record. `_source`, `_index`, `_id`
  and document/version metadata must still match. Conflicting bytes are
  quarantined separately. CloudTrail and Zeek retries require the same bytes.
  `append_summary` appends a separately identified derived claim.
- Custody retains the layer, parent handle, producer, UTC receipt time, native
  locator and SHA-256 of the exact bytes. A scoped `Reader` can inspect live
  custody, including a locator-verified raw-only delivery. Only
  `Store.inspect_raw` on the restricted human channel accepts a purpose-bound
  `evidence.inspect_raw` grant; it records the inspection decision before release.
  File administrators remain inside the trust boundary; these hashes are not an
  external signature or a backup.
- A claim writer needs `finding.append` authority covering its full read grant
  and current access to all cited handles. The store resolves those citations
  and labels the narrative with the **full authority-issued writer scope**:
  it cannot determine which inputs contributed to free text. An omitted
  citation or narrowed request cannot lower that label. A reader needs every
  labeled index and must still resolve every citation. `Store.save_finding`
  returns an opaque reference. Pass that reference to the recipient, who
  calls `reader.resolve_finding(reference)` under its current grant. The
  narrative and protected native citations stay in the restricted channel.
  `reader.finding(local_id)` enforces the same checks for local lookups.
- The hunter entry point is `ReadTools.search(Search(start, end, code, limit))`.
  It has no SQL, URL, free-text predicate, shell or writer parameter. The
  host binds hunt, episode, seed, budget and scope. Index and time filters are
  applied before limiting. Results are newest first with record ID as the
  tie-breaker. Each `Result` carries `status`, observations and a truncation
  flag. These are available to the host on `Result`; the closed EVIDENCE-v1
  `model_message()` carries only handles and codes. It raises on any non-`ok`
  status; only a successful empty search can produce an empty model message.

| Tool status | Meaning |
| --- | --- |
| `ok` | Query completed, including an empty result. |
| `invalid_request` | Unknown code, malformed input, nonpositive or >1-hour window, or limit outside 1–50. |
| `denied` | Current grant, scope or one of the requested handles cannot authorize the whole result. |
| `budget_exhausted` | Hunt used its configured allowance (maximum 50 calls). |
| `timeout` / `backend_unavailable` | Authority/storage timed out or the store/audit could not complete. |
| `integrity_error` | A selected record failed verification. |
| `dispatch_closed` | This worker has finished or the hunt is sealed or legacy. No call was dispatched. |

Only `ok` can carry observations. A reservation and audit entry commit before
lookup; invalid and denied attempts use the same budget. An unfinished lookup
leaves an `interrupted` reservation. Restarting or opening a second worker
cannot replenish the budget. Use one SQLite connection and `ReadTools`
instance per worker. The restricted audit records the hunt, worker, time,
strategy, submitted query, decision and released handles.

At hunt creation SQLite stores an ingestion checkpoint with the hunt binding.
Searches, pinned-handle resolution, custody and evaluator records from
`tools.evidence` all use that checkpoint, including after a worker restarts.
An event arriving late with an old **event** timestamp, a later summary, or
normalization of a previously raw-only delivery cannot enter the earlier
export. Grants are still checked at read time. To give two strategies the
same starting evidence, call `reader.snapshot()` **once before either hunt**
and pass that view to both. Use a new hunt for later arrivals.

**Migration (SQLite `user_version=2`).** Existing completed lineages keep
their bytes, sequence order and handles. Old raw-only rows lack an attested
identity check: their bytes and original receipts move to quarantine and
their old handles are retired. Correct redelivery gets a fresh handle and a
sequence above the retired one. Labeled findings gain references; older
unlabeled narratives stay restricted. A hunt with a checkpoint but no worker
receipts can be inspected, but cannot be resumed for dispatch or scored. A
hunt without a checkpoint cannot be reopened. Migration does not reclassify
old events. Use a fresh store for the approved pilot; previously frozen
bundles retain their original evidence.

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
evidence. `pin_context(tools.evidence, selection)` prepares that bounded list
without looking at a cue or its answer. Register it before the hunt's first
call. The store saves the ordered handles once, including an empty list.
On resume, `retriever("fixed-rag", tools)` reuses them; proposing different
handles or order fails. Each delivery revalidates the entire list, even
when the requested limit is smaller. E123 also uses `time-window-only`:
it takes the same cue, window, ordering and result limit as active search,
but does not filter by the observation code. All modes audit the submitted cue.

Use `freeze_evidence(tools.evidence, incident_id)` and
`freeze_retrieval(tools, episode_id, seed)` with PR #40. An unpinned reader
cannot be used to export historical evidence. The evaluator gets stable event keys and
record handles; only the restricted store retains native locators. The trace
includes the validated query text and the IDs actually released, in call
order. Use `tools.audit(episode_id, seed)` for live diagnostics. For a
handoff, finish dispatching: **each worker calls `tools.finish_worker()`**
before closing its connection. Workers number attempts before reservation.
`freeze_retrieval` finishes its own worker, verifies that every attempt from
one through each worker's final count has a durable completed entry, then seals the
hunt. Sealed hunts support repeat export but no further dispatch. Ordinary
searches count in reconciliation; only retrieval strategies enter the
evaluator's retrieval count.

A lost reservation, unfinished call or worker, wrong episode/seed, or
redacted argument (`<invalid>`) raises `UnverifiedTraceError`. A new
verified zero-call run exports an empty trace. An abandoned worker has
no trustworthy final count, even if the rows look complete: record the
run as unverified. A clean worker restart calls `finish_worker()` before
closing and binds the replacement worker to the same hunt.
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
