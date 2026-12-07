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
| Raw event | The collector preserves the exact source bytes in restricted storage. The locator is `(org_id, incident_id, source_index, event_id)`. `source_index` is a concrete registered index or log partition, never a search alias or a row number in a result. |
| Normalized record | A separately identified, versioned representation derived from the raw event. Normalizing or pseudonymizing must not change the raw bytes. |
| Summary | A separately identified statement derived from the normalized record. It is a claim to check, never a replacement for either parent. |

Each representation gets its own store-issued `record_id` and SHA-256 of **its
own bytes**. In the snapshot, `utf8` means the exact UTF-8 encoding of the
string, without an added newline; `base64` means the strictly decoded bytes.
Nesting an event's three records binds each child to its parent. A retry may
reuse a handle only for the same partition, locator, layer, parent and bytes.
Append revisions with new handles and preserve prior lineages. A second raw
payload at the same locator is a conflict to investigate, never an overwrite.
Retain the raw event even if processing fails; only completed lineages appear
in this snapshot. Only the registered collector may attest to the raw event
and the approved adapter to its normalization. Record producer, time and
derivation in the store's custody log. A digest alone does not identify who
supplied a record.

Every finding carries at least one `{record_id, event_id, source_index}`
citation. When the model proposes a handle, the trusted resolver supplies the
locator from the store before the finding can be accepted. A finding spanning
events cites **each** contributing event; a summary alone cannot stand in for
missing sources. Resolve the handle inside
the authorized incident, verify its digest and parents, and compare **both**
locator fields with stored metadata. Reject the whole finding on a missing,
ambiguous, corrupt or out-of-scope citation. A valid citation establishes what
was observed; it does not establish that an interpretation is correct.

The [proposed evaluator interface](https://github.com/Darth-218/LBATH/pull/40)
uses `record_id` in a finding and `{record_id, event_id, sha256}` in frozen
evidence, with optional host and timestamp. Export only in-scope, citable
records in that shape; keep the protected source-index lookup in the store.
Event IDs must be unambiguous within the export: if native IDs collide across
sources, the adapter assigns stable event IDs and retains the native locators.
The evaluator does not need raw payloads, identity mappings or hidden labels
in the evidence export.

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
`evidence.inspect_raw` grant issued to a human for a recorded investigative
purpose, with the same scope and audit checks as reidentification. It is valid
only on the restricted analyst channel. Neither operation grants response
authority or access to the reversal table.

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
citation returns nothing.

From the repository root, with the dependencies in
[`research/requirements.txt`](../research/requirements.txt) available, run:

```sh
python3 artifacts/evidence-contract-v1/test_contract.py -v
bash scripts/check.sh docs
```

These [conformance examples](../artifacts/evidence-contract-v1/test_contract.py)
exercise the contract on synthetic data. The telemetry adapter (#8), scoped
tools (#9), evidence store (#10), retrieval (#11) and bus (#19) must enforce
it at their runtime boundaries. A change to the citation, authority or
model-visible format requires a new contract version with migration examples.

Design sources: the research notes on [incident-scoped evidence and citations](../research/notes/arxiv-2409.02572.yaml),
[deterministic verification](../research/notes/arxiv-2504.05006.yaml) and
[memory and message-bus trust](../research/notes/doi-10.3390_electronics15122740.yaml).
