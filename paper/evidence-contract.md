# Evidence, memory, and security context (EVIDENCE-v1)

Given a finding and an authenticated analyst, which original events can that
analyst verify? This is the Phase 0 contract for [#7](https://github.com/Darth-218/LBATH/issues/7).
Pin `EVIDENCE-v1` in the run configuration. Its [schema](../artifacts/evidence-contract-v1/contract.schema.json)
defines a citation-ready incident snapshot, a `securityContext` for component
calls, an authority-issued `readGrant`, and a `modelMessage` for the part a
model may see. A valid JSON shape proves neither provenance nor permission.

## From finding to original event

| Retain together | Identity and contents |
| --- | --- |
| Raw event | The collector preserves the exact source bytes in restricted storage. The locator is `(org_id, incident_id, source_index, event_id)`. `source_index` is the concrete registered index or log partition (for example, `.ds-lab-network-000001`), and `event_id` is native to that source. Neither an index alias nor a row number in a search result identifies the original event. |
| Normalized record | A separately identified, versioned representation derived from the raw event. Normalizing or pseudonymizing must not change the raw bytes. |
| Summary | A separately identified statement derived from the normalized record. It is a claim to check, never a replacement for either parent. |

Each representation gets its own store-issued `record_id` and SHA-256 of **its
own bytes**. In the snapshot, `utf8` means the exact UTF-8 encoding of the
string, without an added newline; `base64` means the strictly decoded bytes.
Nesting an event's three records binds each child to its parent. A retry may
reuse a handle only for the same partition, locator, layer, parent and bytes.
Append revisions with new handles and preserve prior lineages. A second raw
payload at the same locator is a conflict to investigate, never an overwrite.
Retain the raw delivery even if processing fails. When its embedded identity
contradicts the collector's locator or cannot be checked, keep the bytes and
receipt in collector-only quarantine. The claimed source must not gain raw
inspection rights or reserve the locator. Only completed lineages appear
in this snapshot. Only the registered collector may attest to the raw event
and the approved adapter to its normalization. Record producer, time and
derivation in the store's custody log. A digest alone does not identify who
supplied a record.

Treat `source_index` as a literal database label. A `.` or `..` component
delimited by `/` or `:` is invalid, including at either end. Do not turn a
rejected label into another source by normalizing it. Names such as
`lab/cloud.audit` and `.ds-lab-network-000001` still require exact grants.

Every finding carries at least one `{record_id, event_id, source_index}`
citation. When the model proposes a handle, the trusted resolver supplies the
locator from the store before the finding can be accepted. A finding spanning
events cites **each** contributing event; a summary alone cannot stand in for
missing sources. Resolve the handle inside
the authorized incident, verify its digest and parents, and compare **both**
locator fields with stored metadata. Reject the whole finding on a missing,
ambiguous, corrupt or out-of-scope citation. A valid citation establishes what
was observed; it does not establish that an interpretation is correct.

Hand off a **finding reference**, not a copy of its text and citations.
The receiving store reader resolves the reference under its own current
grant, checks the narrative's full stored scope and verifies every citation.
The restricted v1 snapshot has no portable permission label; a downstream
reader cannot infer one from the indices still visible in the citations.

### Freezing evidence for the evaluator

The [evaluator](https://github.com/Darth-218/LBATH/pull/40) resolves findings
by `record_id` and indexes events by `event_id` alone. A native ID such as
`evt-0042` can occur in two sources. Preserve it and the source index in
the store and in analyst citations. For the evaluator, use the
[reference projection](../artifacts/evidence-contract-v1/evidence_export.py):

1. Start with the citable records selected by the store for this run. Recheck
   the read grant and the entire selection's scope before releasing any rows.
2. Verify the bytes and bindings, then emit one `{record_id, event_id, sha256}`
   row per distinct `record_id`, sorted by handle. Identical retries or shared
   parents of revisions add no rows; a conflicting binding fails the export.
   A new summary handle adds one row, associated with the same event. These
   are the three required fields; the evaluator also accepts an authorized,
   pseudonymized host and a timezone-aware timestamp when available.
3. For **every** exported `event_id`, call `evaluator_event_id` on the full
   native locator, even in a single-source run. In order, UTF-8 encode
   `org_id`, `incident_id`, `source_index` and native `event_id`, without
   case folding or Unicode normalization. Prefix each field's bytes with its
   byte length as an unsigned 8-byte big-endian integer. The key is `evt-v1-`
   plus the lowercase hex SHA-256 of the four concatenated, length-prefixed
   fields. This key is for joining records, not for granting access or
   replacing pseudonymization. Row order and the presence of other events
   do not affect it.

Every layer for one native event gets the same evaluator key. A finding still
cites the original record handle; authorized resolution still yields the
original index and event ID. For a new run, the harness and offline scorer use
the same locator-to-key rule for event references, including answer keys.
If an older reference is ambiguous and its source is unknown, stop rather
than guessing. Previously frozen bundles stay paired with their original
answer keys. No source-index mapping, raw bytes or hidden labels are included
in the exported rows.

## Authorization at every component boundary

The identity service authenticates the caller and supplies a **current grant
for the operation**. A request carries its originating `org_id`, `user_id`,
`role`, `incident_id` and `data_scope` (a nonempty set of concrete source
indices). None of these fields can grant authority by appearing in tool
arguments, telemetry, a prompt or a bus message.

1. Deny if the grant, required context, authenticated delegation or requested
   operation is missing, invalid, expired or revoked. Bind org, originating
   user, role and incident to the grant. A service acting for a user must also
   have its own permission; forwarding may narrow scope but never widen it.
2. Require the requested indices to be a subset of the grant. Select the
   storage partition by the trusted org and incident; require the **stored**
   source index of every returned record to be in the requested scope.
   A dot-prefixed backing index requires the same exact grant as a visible
   index. A stream name or wildcard cannot stand in for that grant.
3. Enforce this on tool dispatch **and** result release, store writes and
   reads (including citation resolution), retrieval/cache hits, memory
   promotion, bus send/receive, and export. Recheck current access on replay.
   For a multi-source result check every source before releasing any of it.
4. On denial return no payload, locator, partial result or existence hint.
   Audit the principal, operation, incident, decision and reason inside the
   restricted boundary; do not put raw text, secrets or reversal mappings in
   the audit log.

An `evidence.read` grant can resolve the raw record's locator and digest but
cannot disclose its original bytes. Releasing those bytes requires a separate
`evidence.inspect_raw` grant for a recorded investigative purpose. The
authority authenticates both the human and the current connection; the store
requires those claims in the grant and rechecks the grant before release.
Neither operation grants response authority or access to the reversal table.

**Raw-grant migration.** An old `{operation, context, purpose}` inspection
grant is insufficient. The authority must reissue it for the authenticated
connection with `grant_version=RAW-INSPECTION-v2`, `subject_kind=human`
and `channel=restricted_analyst`. See `raw_inspection_a` in
the [worked fixture](../artifacts/evidence-contract-v1/example.json). An
analyst role or a claim added to a request cannot supply those assurances.
Ordinary `evidence.read` grants and the EVIDENCE-v1 snapshot and model message
keep their formats.

For each inspection the restricted store records the attempted operation
(`evidence.inspect_raw`), the authority's investigative purpose, the access
decision, and a separate reason for that decision. For example, a valid
request records `allowed / authorized`; a grant that changes before release
records `denied / grant_changed`. See [the store audit and migration](../telemetry/README.md#store-and-read-boundary-9-10)
for the identity and handle fields and the treatment of older receipts.

## What reaches a model, memory or another agent

Tool output, retrieved documents, generated summaries and peer messages are
untrusted data. The receiving boundary authenticates the producer, checks
scope, resolves references, and constructs a **fresh** `modelMessage`. The
model sees only its kind (`tool_result` or `agent_handoff`) and observations:
a store-issued record handle, an adapter-approved observation code and, if
needed, an incident-issued subject token. Validate the closed schema and the
code/token registries. A string matching the syntax is not proof it was issued.
Enforce the tool's result and size limits before delivery. Omit unreviewed
fields and free text; reject an unresolvable reference or an unknown required
code. Do not fall back to forwarding the original message on error.

| Boundary | What may persist or be forwarded |
| --- | --- |
| Incident memory | Keep source evidence immutable. An agent may propose a derived note with citations in the same incident. Only a trusted writer that resolves **all** citations may append it as a derived claim. Label the note with all contributing source indices; a reader must be authorized for every one. Repetition, retrieval rank or another agent's agreement never promotes text to fact, policy or instructions. |
| Message bus | Bind sender, recipient, originating context and message ID in authenticated transport metadata outside the model view. The receiver reauthorizes and rebuilds observations from stored evidence. Reject forged, stale or misaddressed messages; a replayed ID must not create a second memory write. No handoff may alter identity, permissions or prompts. |
| Invalid input | Withhold it from the model and shared memory; record the reason for review. Prior messages and cached observations are not grants. |

## Reversible pseudonymization

Before data leaves the restricted ingestion boundary, replace identifying values
with opaque random tokens scoped to `(org_id, incident_id, entity type)`. The
same entity within that scope gets the same token, including on retries.
Across incidents or organizations it gets an independent token. Store the
mapping separately in a protected vault; keep raw evidence inside its own
access boundary. Neither original identifiers nor the reversal table belong
in model inputs, bus payloads, shared memory, evaluator exports or traces.

Only a specifically authorized human investigator may request reversal through
the vault for an in-scope incident and a recorded purpose. Recheck the grant
and source scope, audit the decision, and return the value only through the
restricted analyst channel. An agent cannot reverse a token. If the mapping
or permission is unavailable, keep the token opaque. Apply the approved
retention/deletion policy to the vault separately from evidence snapshots.

## Worked example and verification

In the [synthetic example](../artifacts/evidence-contract-v1/example.json),
finding `f-01` cites `r-a002`. Analyst A can follow that normalized record to
event `evt-0042` in `lab-auth-0001` and verify the digest of raw record `r-a001`.
With the separate `raw_inspection_a` grant, A can inspect its bytes. The model
receives `auth.login_failed` and a subject token; it never receives the raw
actor or the log's comment. Analyst B has a valid grant with the **same**
incident and index names in a different organization. Even knowing the exact
citation returns nothing. The example also contains a network flow from
`.ds-lab-network-000001` with the same native ID as the login. With both
indices in scope, the frozen export contains two events and six records.

From the repository root, with the dependencies in
[`research/requirements.txt`](../research/requirements.txt) available, run:

```sh
python3 -B artifacts/evidence-contract-v1/test_contract.py -v
bash scripts/check.sh docs
```

These [conformance examples](../artifacts/evidence-contract-v1/test_contract.py)
exercise the contract on synthetic data. The telemetry adapter (#8), scoped
tools (#9), evidence store (#10), retrieval (#11) and bus (#19) must enforce
it at their runtime boundaries. A change to the citation, authority or
model-visible format requires a new contract version with migration examples.
The [issue #7 notes](../artifacts/evidence-contract-v1/issue-7-notes.md)
record the review findings and how to reproduce the real evaluator-loader check.

Design sources: the research notes on [incident-scoped evidence and citations](../research/notes/arxiv-2409.02572.yaml),
[deterministic verification](../research/notes/arxiv-2504.05006.yaml) and
[memory and message-bus trust](../research/notes/doi-10.3390_electronics15122740.yaml).
