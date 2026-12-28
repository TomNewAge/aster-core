# ASTER-CORE FEP TypeScript Consumer and Publisher Extension

**Version:** 0.1.0-alpha.2  
**Status:** Experimental interoperability prototype  
**Protocol:** FEP 0.1-draft

This package contains an independent TypeScript read client for FEP 0.1 and a narrowly scoped client for the optional publisher API implemented by the Python reference server.

## FEP read client

- Fetch and validate the FEP 0.1 discovery envelope.
- Enforce same-origin endpoint URLs and HTTPS, with loopback HTTP allowed only when explicitly enabled for local tests.
- List records and validate origin-local record references.
- Retrieve records and support ETag conditional requests.
- Consume the separately advertised experimental change-feed extension with cursor-based pagination and resumable checkpoints.
- Never automatically fetch links embedded in records.
- Reject invalid record keys and restricted records in the unauthenticated profile.


## Incremental synchronization engine

`synchronizeChanges()` applies a bounded number of change-feed pages to a local projection. The caller supplies a `SyncTarget` with idempotent `upsert` and `remove` operations keyed by the participant-local record key. `upsert` events retrieve the current record; `withdrawn` and `removed` events remove it from the local public projection.

The function returns an opaque checkpoint only after all events in the processed pages have been applied. Persist that checkpoint after the function resolves, then pass it into the next run. If a local write fails, the function throws and the caller must keep its previous checkpoint; events may be replayed, so target operations must be idempotent. `maxPages` bounds each run and lets a worker yield before continuing from the returned checkpoint.

Example:

```ts
import { synchronizeChanges } from "./sync.js";

const result = await synchronizeChanges(client, localProjection, savedCheckpoint, {
  limit: 50,
  maxPages: 10
});
await checkpointStore.save(participantId, result.checkpoint);
```

### SQLite persistence adapter

`SqliteSyncStore` provides a local SQLite projection using Node.js 22.5+'s built-in `node:sqlite` module. It stores records per participant, preserves withdrawn/removed records as tombstones, guards against older replayed events overwriting newer local state, and stores an opaque checkpoint per participant. The adapter is experimental and inherits the runtime's `node:sqlite` experimental status.

```ts
import { SqliteSyncStore } from "./sqlite-store.js";
import { synchronizeChanges } from "./sync.js";

const store = new SqliteSyncStore("./fep-cache.sqlite");
const participantId = discovery.participant.id;
const result = await synchronizeChanges(client, store.targetFor(participantId),
  store.getCheckpoint(participantId), { limit: 50, maxPages: 10 });
store.saveCheckpoint(participantId, result.checkpoint);
store.close();
```

The checkpoint is saved only after synchronization has completed successfully. A crash between applying records and saving the checkpoint can replay events; the adapter's revision/sequence guards make those replays idempotent. The SQLite database is a local cache, not a source of federation-wide truth.

## Multi-participant sync coordinator

`SyncCoordinator` manages a registry of participant clients and synchronizes them independently against the same SQLite store. A failure from one participant is reported in that participant's result and does not block the others. Each checkpoint is saved only after its own synchronization pass succeeds. Overlapping requests for the same participant share one in-flight run; separate participants can progress concurrently.

```ts
import { SyncCoordinator } from "./coordinator.js";

const coordinator = new SyncCoordinator(store);
coordinator.register({ id: discovery.participant.id, client });
const results = await coordinator.synchronizeAll({ limit: 50, maxPages: 10 });
// Inspect each result's status; failed participants retain their previous checkpoint.
```

### Participant health and retry policy

The coordinator persists per-participant health metadata: last attempt, last successful sync, consecutive failures, last error, processed-event count, and next retry time. Failed runs use bounded exponential backoff (default: 1 second base, capped at 5 minutes). A participant whose retry time has not arrived returns `status: "deferred"` without making a network request. Set `force: true` for an explicit operator-triggered retry. A successful run clears the failure count and retry schedule.

`getHealth(participantId)` and `listHealth()` expose this state for monitoring. The coordinator does not create timers or schedule recurring jobs; a host worker decides when to call it again.

## Federation observability and diagnostic export

The coordinator exposes `getDiagnostics()` and `exportDiagnostics()`. The report is versioned as `aster-fep-observability` `0.1-alpha` and includes registered participant counts, health classifications, last-success freshness, consecutive failures, retry times, last errors, and the sum of events processed in each participant's last successful run.

Health classifications are policy-derived, not authoritative reachability proofs:
- `healthy`: a successful sync falls within the configured freshness threshold and the participant is below the failure threshold.
- `degraded`: the last success is stale or its timestamp cannot be interpreted.
- `offline`: the configured consecutive-failure threshold is reached before a successful recovery.
- `unknown`: no successful sync is known and the failure threshold has not been reached.

Example JSON export:

```ts
const diagnostics = coordinator.getDiagnostics({
  freshnessThresholdMs: 15 * 60_000,
  offlineAfterFailures: 3
});
const json = coordinator.exportDiagnostics();
```

These metrics describe observations made by this consumer. They are not a federation-wide availability SLA, and event totals are per participant's most recent successful run rather than a historical throughput time series.

## Local diagnostics HTTP API and sync history

`createDiagnosticsServer()` exposes a read-only HTTP API bound to loopback by default (`127.0.0.1`):
- `GET /monitor` — local read-only HTML dashboard with participant health and synchronization metrics; refreshes every 30 seconds. Participant IDs open a detail view with recent sync runs and the applied-event timeline.
- `GET /participant?participantId=...` — one registered participant’s diagnostic state, last 100 sync runs, and aggregate metrics.
- `GET /events?participantId=...&limit=100` — the most recent locally applied change-feed events, including source sequence, operation, applied action, revision, publisher timestamp, and local observation time.
- `GET /healthz` — process-level health response.
- `GET /diagnostics` — versioned federation diagnostics JSON.
- `GET /participants` — participant health rows.
- `GET /history?participantId=...&limit=100` — recent synchronization attempts for one participant.

Only GET is accepted. Unknown paths return 404, invalid history parameters return 400, and responses disable caching. This endpoint is intentionally unauthenticated only because it is loopback-bound; do not expose it through a reverse proxy or bind it to a public interface without adding an authentication and authorization layer.

The SQLite store now retains a bounded-by-database-growth append-only history of successful and failed synchronization runs. Each row includes start/end timestamps, outcome, processed-event count and (on failure) the error. This supports a basic freshness/throughput timeline; operators should define a retention policy before using it for long-running deployments.


## Optional publisher extension client

`FepPublisherClient` supports:
- `POST /publisher/v1/records` to publish a record.
- `PUT /publisher/v1/records/{record_key}` with `If-Match` to update an owned record.
- `DELETE /publisher/v1/records/{record_key}` with `If-Match` to logically withdraw an owned record.

**Important boundary:** this authenticated publisher API is a Python reference-implementation extension, not a write capability in FEP 0.1. The FEP discovery document correctly continues to advertise `write_api: false`. The client is intended for trusted operator-side Node.js use; never expose its bearer token to browser code, commit it, or put it in a URL.


## Peer transport and mutual authentication (experimental)

`createPeerTransportServer()` exposes `POST /peer/v1/trust-messages`. The sender authenticates the HTTP method, path, UTC timestamp, random nonce and SHA-256 body digest with an Ed25519 signature. The receiver verifies the sender through an operator-provisioned participant-key registry before parsing or applying the trust message. The response is independently signed by the receiver; the client pins the expected peer participant ID and verifies that response signature and request nonce.

`PeerReplayStore` persists sender/nonce claims and sender/message-ID outcomes in SQLite. A repeated nonce is rejected; a repeated message ID with the same body returns the stored result as an idempotent duplicate; reuse of a message ID with a different body returns HTTP 409. Message results and nonce claims survive process restarts. The transport applies the existing distributed trust verifier only after request authentication. For file-backed databases the replay store enables SQLite WAL mode, requests full synchronous durability, and configures a bounded busy wait. Nonce claims use `INSERT ... ON CONFLICT DO NOTHING`, so concurrent connections cannot both claim the same sender/nonce; storage errors are not silently reclassified as replays. The test suite exercises concurrent duplicate deliveries, cross-connection uniqueness, database reopen recovery and interrupted network connections. WAL sidecar files must be included in SQLite-consistent backups; operators should use SQLite's backup API or stop writers before copying the database.

Minimal server wiring:

```ts
const replay = new PeerReplayStore("./peer-replay.sqlite");
const server = createPeerTransportServer({
  localParticipantId,
  store: trustStore,
  replayStore: replay,
  verifyPeerSignature: (participantId, keyId, payload, signature, signedAt) =>
    identityStore.verifyParticipantSignatureAt(participantId, keyId, payload, signature, signedAt),
  responseKeyId: localKeyId,
  responsePrivateKey: localPrivateKey
});
server.listen(8443, "127.0.0.1");
```

Client calls use `sendDistributedTrustMessage(url, message, options)`; configure `verifyPeerResponse` with the recipient's independently provisioned public-key registry. Use HTTPS with certificate validation in any network deployment. The HTTP transport is deliberately not a replacement for TLS.

### Security limits

- Mutual authentication is application-layer Ed25519 request/response signing. Peer public keys, participant-to-key bindings, revocation state and trust roots must be provisioned and governed out of band; this prototype does not implement certificate issuance or discovery.
- Deploy behind correctly configured TLS (prefer mTLS as an additional channel control). The HTTP client supports HTTP for local integration only; it does not itself enforce HTTPS.
- Timestamp freshness uses a bounded clock-skew window. Hosts need synchronized clocks. Nonces and message IDs are retained indefinitely in this alpha; operators must plan database growth and secure backups.
- SQLite uniqueness provides durable replay claims for one shared database file. Multi-host deployments require a shared transactional store with equivalent uniqueness/atomicity; copying separate SQLite files does not provide global replay protection.
- Request signatures cover method, path, timestamp, nonce and exact body bytes, but not proxy metadata or the remote network endpoint. Restrict ingress, validate reverse-proxy configuration and apply rate limits at the edge.
- The API has a bounded request body but no built-in per-peer quotas, queueing, circuit breaker, distributed denial-of-service protection or operational key rotation workflow.
- Response signatures authenticate the responding participant and response body; clients must still validate the expected participant ID and manage trusted peer keys safely.
- This remains an experimental alpha transport. It is not a security certification, production-ready federation service or proof of global consensus.

## Requirements and tests

- Node.js 22.5+ (built-in `node:sqlite` adapter)
- Python 3.11+ for cross-language integration tests
- npm

Run:

```bash
npm install
npm test
```

Tests include local TypeScript consumer fixtures, shared FEP test vectors, Python reference server → TypeScript consumer exchange including change-feed pagination, and TypeScript publisher client → Python reference publisher API → TypeScript read-back. The integration uses synthetic records, an isolated SQLite database, loopback HTTP and a temporary test token.

## Shared FEP test vectors

The repository-level `tests/fep-vectors/` directory is the language-neutral fixture set:

- `valid-records.json`: minimum valid examples for initiative, need, offer and resource.
- `invalid-records.json`: invalid records with stable case IDs and expected validation failure categories.
- `protocol-cases.json`: read-endpoint requests with expected HTTP statuses and, where applicable, error codes.

The Python reference tests validate records against the checked-in JSON Schemas and execute the protocol cases against the HTTP server. The TypeScript tests consume the same protocol cases against the Python server and check vector-set integrity. TypeScript's record checks remain common-envelope checks; they are not a replacement for full JSON Schema validation.

## Security and conformance boundaries

- Redirects are rejected; the configured participant origin is the only accepted endpoint origin.
- Consumer and conformance responses are capped at 1 MiB, redirects are rejected and advertised URLs must remain same-origin. These controls do not replace DNS/IP-level SSRF protections: do not expose the client or probe as a public fetch service for untrusted targets without resolver/IP allowlists and outbound network restrictions.
- The TypeScript client validates the common record envelope, not every type-specific JSON Schema.
- The bearer token is a single operator credential in the Python prototype, not a complete multi-user authorization system.
- Logical withdrawal changes record status; it is not physical erasure.
- No children's personal or safeguarding information is used.
- This alpha is not production-ready and does not claim complete FEP conformance.

## Black-box conformance harness

The package includes a read-profile probe that tests a participant over HTTP without importing its implementation:

```bash
npm run conformance -- https://participant.example
```

For local development only:

```bash
npm run conformance -- http://127.0.0.1:8101 --allow-loopback-http
```

The command writes a machine-readable JSON report to stdout and exits non-zero when a required check fails. The report distinguishes passed, failed and skipped checks. It probes discovery, advertised capabilities, collection envelope and item references, retrieval of one available public record, ETag and Last-Modified conditional requests, unsupported record-type handling, and unknown-record handling.

The harness is intentionally conservative: it does not claim that skipped checks passed; it does not infer that a participant is non-conformant merely because its public collection is empty; it does not test the optional publisher extension; and it does not replace full JSON Schema validation, DNS/IP SSRF review, identity verification, safeguarding review or a complete normative conformance suite. Its current checks are an alpha diagnostic profile and should be versioned as the protocol profile matures.

The alpha.2 harness also walks a multi-page collection (up to ten pages), checks that cursor traversal does not repeat record keys, and probes malformed cursors and invalid record keys. Pagination is reported as skipped when the participant has no second page at a page size of one; this is not counted as a pass.


### Aggregated synchronization metrics

The local diagnostics server exposes `GET /metrics` and the optional
`since` query parameter (canonical ISO-8601 UTC timestamp). It returns
global and per-participant run counts, successes, errors, processed events,
average run duration, and the most recent successful run. Metrics are derived
from the local append-only sync history; they are not a measure of remote
participant availability.


### Applied event journal

The coordinator writes an event-journal row after each local projection operation completes. Rows preserve participant identity, source sequence, record key/id/type, feed operation, intended local action, operation result (`applied` or `ignored_stale`), revision, publisher timestamp, and local observation timestamp. SQLite upsert/remove methods return `false` when a revision/sequence guard rejects an older event; this is journalled as `ignored_stale`, not as an applied mutation. Existing databases are migrated with a default `applied` result for historical rows, whose original operation outcome cannot be reconstructed. A unique
(participant, sequence) constraint makes replayed journal writes idempotent.
This is a processed-event audit trail, not a raw network trace: events whose
local operation throws are not journalled; stale operations are retained with
`result: "ignored_stale"`. Integrity checks compare projections only with rows
whose result is `applied`.


### Participant integrity audit

`GET /audit?participantId=...` performs a read-only local consistency check
between the applied-event journal and the participant-scoped local projection.
It reports journal rows whose corresponding projection is absent or has an
older change sequence, and flags a journal with no stored checkpoint. It does
not decode opaque checkpoints, prove remote feed completeness, or claim
cryptographic integrity. A projection newer than a journal event is expected
when later changes have already been applied.


Audit snapshots are persisted only through the explicit operator action
`POST /audit/run?participantId=...`. The read-only
`GET /audit/history?participantId=...&limit=50` endpoint returns recent
versioned snapshots for comparison by an external tool. The current alpha
stores immutable report JSON snapshots; it does not calculate a score or
automatically infer severity from findings.


### Integrity audit comparison

`GET /audit/diff?participantId=...` compares the two most recent persisted
audit snapshots. It separates newly observed, resolved, and persistent finding
codes. When fewer than two snapshots exist, the response explicitly reports
`insufficient_history`; no trend or score is inferred. This comparison is
based on finding-code presence only and does not imply severity or root cause.

### Local projection provenance

Each local record projection retains participant-scoped source sequence, source revision and publisher `updated_at`, plus the locally observed timestamp and source feed operation. For active records, `contentSha256` is SHA-256 over the UTF-8 bytes of the exact `JSON.stringify(record)` representation stored in the local projection. This is a local content-change detector, not a canonical cross-implementation digest, publisher signature, proof of origin, or identity-verification mechanism. Tombstones retain operation and observation metadata but no body digest. Existing projection tables are migrated with explicit legacy defaults; old rows have an empty observation timestamp and no digest because those values cannot be reconstructed.

### Local provenance verification

`GET /provenance?participantId=...` recalculates SHA-256 over each active projection row’s stored JSON text and compares it with the locally stored digest. It reports verified records, digest mismatches, and legacy active rows without a digest. Tombstones are expected to have no body digest. This is a local consistency check only: it does not authenticate the publisher, prove source origin, or verify a digital signature. The digest is based on the exact locally stored JSON serialization, not a protocol-wide canonical JSON representation.

Provenance verification can be recorded as an operator-triggered snapshot with
`POST /provenance/run?participantId=...`; `GET /provenance/history?participantId=...&limit=50`
returns the latest persisted reports. `GET /provenance` remains a read-only live
check and does not create history. Snapshots are local observations, not signed
attestations. They record what this consumer found at a point in time and do not
prove that the publisher supplied truthful data or that the remote source has not changed.

### Local participant key registry (experimental trust primitive)

The SQLite adapter can maintain an operator-provisioned, participant-scoped
Ed25519 public-key registry. registerParticipantKey() validates the PEM key
type and stores a key identifier, algorithm, creation timestamp and active
status. revokeParticipantKey() records a revocation timestamp without
deleting the historical key row. listParticipantKeys() exposes lifecycle
metadata without exposing private key material (the store never accepts or
stores private keys).

verifyParticipantSignature() verifies an Ed25519 signature over the exact
UTF-8 payload string supplied by the caller. The signature is base64url
encoded. Verification distinguishes an unknown key, a revoked key and an
invalid signature. A revoked key is never accepted for new verification.

This is a local trust primitive, not yet a FEP identity standard. Keys must be
provisioned through a trusted operator channel; this implementation does not
discover keys from participant metadata, establish legal identity, authenticate
an organization, define a canonical signed-record representation, or provide
key-rotation proofs. A valid signature proves only that the supplied payload
was signed by the private key corresponding to the registered public key.


### Experimental participant identity statement

The `identity.ts` module defines a minimal, time-bounded key-binding
statement with a participant ID, key ID, issue time and expiry time. It is
separate from normative FEP 0.1 and is verified against the local,
operator-provisioned Ed25519 key registry.

The alpha serializer emits the six fields in a fixed order and signs the
exact UTF-8 bytes of that JSON string. This is a package-local deterministic
encoding only; it is not RFC 8785/JCS and must not be treated as a
protocol-wide canonical JSON format. Unknown or missing fields and
non-canonical timestamps are rejected. Statements are valid from
`issued_at` inclusive until `expires_at` exclusive.

Example:

```ts
import {
  signParticipantIdentityStatement,
  verifyParticipantIdentityStatement
} from "./identity.js";

const signature = signParticipantIdentityStatement(statement, privateKey);
const result = verifyParticipantIdentityStatement(store, statement, signature);
```

Private keys remain with the signer and are never stored by this module.
Verification distinguishes malformed statements, time-window failures,
unknown/revoked keys and invalid signatures. A valid result proves only
possession of the private key corresponding to a locally registered public
key for the stated participant ID. It does not establish legal identity,
organizational authority, domain ownership, or trustworthiness, and it does
not attest to any FEP record. Key provisioning and revocation remain
operator-controlled. This format is experimental and may change before any
interoperability commitment.


### Experimental signed-record envelope

The `signed-record.ts` module adds an experimental Ed25519 attestation
envelope for an individual FEP record. It binds the participant ID, key ID,
record ID, record revision, SHA-256 digest, issue time and expiry time.
The digest is calculated over the UTF-8 bytes of the exact
`JSON.stringify(record)` representation used by this TypeScript package.
The envelope itself is serialized in a fixed property order and the signature
covers those exact UTF-8 bytes.

This is a package-local alpha encoding, not RFC 8785/JCS and not a
protocol-wide canonicalization rule. Cross-language implementations must not
assume that independently serialized JSON will produce the same digest.
A future interoperable profile must specify canonical record bytes and test
vectors before signatures can be exchanged reliably across implementations.

Example:

```ts
import {
  createSignedRecordEnvelope,
  signRecordEnvelope,
  verifySignedRecord
} from "./signed-record.js";

const envelope = createSignedRecordEnvelope(record, keyId, issuedAt, expiresAt);
const signature = signRecordEnvelope(envelope, privateKey);
const result = verifySignedRecord(store, record, envelope, signature);
```

Verification checks the record's publisher ID, record ID and revision against
the envelope, recomputes the digest, enforces the validity window, and checks
the participant-scoped public key registry and signature. A valid result
supports integrity and key-possession verification for this exact local
serialization. It does not prove that the record's claims are true, establish
legal identity or organizational authority, or make the envelope normative
FEP 0.1. The format is experimental and may change.


### FEP Trust & Verification Profile (experimental)

The `trust-profile.ts` module summarizes the results of identity-statement
and signed-record verification. It reports one of four technical states:

- `unverified`: no supplied verification has succeeded or failed.
- `identity_key_possession_verified`: the identity statement's signature
  and validity window were verified against a locally registered key.
- `record_signature_and_integrity_verified`: the record envelope signature,
  record binding and content digest were verified.
- `verification_failed`: at least one supplied verification failed.

This is deliberately not a trust score. A cryptographically valid signature
does not establish that a participant is honest, that its claims are true,
that an organization has legal authority, or that a record is safe or
beneficial. The report carries these limitations explicitly. A future
federation policy may combine additional independently governed evidence,
but such policy must remain distinct from cryptographic verification.


### Participant key lifecycle and rotation (experimental)

The SQLite adapter now retains an append-only local event history for key
registration, revocation and rotation. `listParticipantKeyEvents()` returns
these events with their timestamps and operator-supplied reason codes.
`rotateParticipantKey()` atomically registers the replacement Ed25519 key,
revokes the previous active key and records both sides of the transition.
A failed rotation rolls back the complete transaction.

The existing `verifyParticipantSignature()` remains a current-status check:
it rejects a key that is presently revoked. The additional
`verifyParticipantSignatureAt()` evaluates whether the key was within its
recorded active interval at the supplied signing time. This allows historical
signatures created before a recorded revocation time to remain verifiable,
while signatures timestamped at or after that time are rejected.

Important limits:
- The supplied signing time is part of the signed envelope only when the
  caller verifies the signature over an envelope that contains it; the store
  method alone cannot prove when a signature was actually created.
- The local event log is not externally witnessed, signed or tamper-evident.
  A database administrator can alter both key state and event history.
- Revocation timestamps are operator-provided effective times, not trusted
  timestamps. A compromised key may require an explicitly earlier effective
  time, with corresponding historical-verification consequences.
- Rotation does not prove continuity of organizational control or possession
  of both keys. A future interoperable profile needs explicit cross-signatures,
  key-transition statements, external timestamping and shared test vectors.
- This remains a local experimental lifecycle primitive, not a normative FEP
  identity or trust standard.


### Dual-signed participant key transition (experimental)

The `key-transition.ts` module defines a transition statement linking an
old participant key to a new one. The statement includes participant ID,
both key IDs, issue time, effective time and a constrained reason code.
It requires two Ed25519 signatures over the same fixed-order serialized
statement: one from the old key and one from the new key.

Verification checks the old signature against the old key's recorded active
interval at the declared issue time, and checks the new signature against the
currently active new key. This is a continuity proof only when both private
keys are available and the local key registry is trustworthy. It is not a
proof of legal identity or independent time.

This dual-signature flow is not a recovery mechanism for a lost or compromised
old private key. Recovery must use a separately governed out-of-band process
or a pre-established recovery authority; it must not pretend that the old
key approved a transition it could not sign. The statement is experimental,
package-local, and not part of normative FEP 0.1.


### Threshold-authorized key recovery (experimental)

The `key-recovery.ts` module provides a recovery statement for cases where
the old participant key is lost, unavailable, or suspected compromised. Unlike
ordinary rotation, it does not require the old key to sign. Instead, the
statement is approved by a configurable threshold of independently provisioned
Ed25519 recovery authorities and includes proof of possession of the new key.

The policy supplies an explicit authority set and threshold (for example,
two valid signatures from three configured authorities). Each authority ID is
counted at most once. The statement binds the participant, old and new key IDs,
the SHA-256 digest of the new key's DER SubjectPublicKeyInfo, issue/effective/
expiry timestamps, and a constrained recovery reason.

This module verifies evidence only; it does not mutate the participant key
registry or automatically revoke/register keys. Applying a verified recovery
must be a separate, controlled operation that checks the effective time,
records the decision, and handles concurrent/replayed requests. Authority
provisioning, independence, threshold governance, secure key custody, and
out-of-band identity checks remain deployment responsibilities. A threshold
signature proves approval by the configured keys, not that those authorities
are honest or that the participant's real-world identity is established.


Recovery application is deliberately separate from evidence verification.
After a matching verification succeeds and the effective time is reached,
`applyVerifiedKeyRecovery` applies the change in one SQLite transaction:
it registers the new key, revokes the old key when still active, and records
the recovery decision. A deterministic recovery identifier and unique
database constraint make replay of the same statement idempotent; reuse of
that identifier for different statement bytes is rejected. This local guard
does not prevent replay across independent installations or provide a
globally witnessed audit trail.


The application boundary re-verifies the complete signed recovery evidence
against the supplied policy and current time immediately before mutation; it
does not accept a caller-provided boolean or verification result as authority.
The verification and SQLite mutation are still separate operations, so
deployments must protect policy integrity and serialize policy changes with
recovery application. The local store's transaction and replay key protect
the mutation itself, not the authority-policy source.


### Versioned recovery authority registry (experimental)

The local SQLite store now supports a participant-scoped recovery authority
registry and immutable, versioned recovery policy snapshots. An operator
registers Ed25519 authority public keys, then creates a policy version with a
threshold and an explicit set of currently active authority IDs. The policy
snapshot copies the public keys into its own immutable versioned record;
subsequent registry changes do not silently rewrite an existing policy.

Recovery statements include `policy_version`, binding their signatures to
the exact policy version intended by the participant. Registry-backed
verification and application resolve that version from SQLite rather than
accepting an arbitrary policy object. Policy versions cannot be overwritten.
A new policy must use a new version identifier.

Revoking an authority prevents it from being included in newly created policy
versions. Existing snapshots remain unchanged for audit reproducibility; this
means emergency compromise handling must create and activate a replacement
policy version and operationally prevent use of the compromised version.
The current alpha does not yet implement signed policy activation, a
participant-side policy head, authority independence proofs, or a globally
consistent policy transition protocol. The registry is local operator-managed
state, not a distributed governance consensus system.


### Recovery policy activation and governance (experimental)

The store maintains a participant-scoped active recovery-policy head.
Policy versions are immutable candidates: creating a version does not activate
it. The initial head requires a threshold-signed bootstrap; later changes
require a threshold-approved transition.

A policy transition statement binds the participant, current and target
versions, a digest of the target threshold and sorted authority/key set, and
issue/effective/expiry times. It must receive Ed25519 approvals meeting the
threshold of the currently active (source) policy. Verification rejects stale
source versions, altered target-policy snapshots, insufficient approvals,
and invalid time windows.

Application re-verifies the transition and atomically advances the active
policy head, recording a transition digest. The store rejects a transition
whose source version is no longer active and makes an identical transition
replay idempotent. This is a local SQLite concurrency and audit mechanism,
not distributed consensus. The initial policy bootstrap remains an operator
action; this alpha does not yet provide signed bootstrap, external witnesses,
policy-head replication, or a protocol-wide canonical encoding standard.


### Signed recovery policy bootstrap (experimental)

Creating a recovery policy version no longer activates it. The initial
active-policy head must be initialized explicitly with a bootstrap statement
signed by the threshold of authorities contained in that candidate policy.
The statement binds the participant, policy version, policy snapshot digest,
issue time and expiry. Verification rejects a missing policy, an already
initialized head, expired or not-yet-valid evidence, a changed policy snapshot,
and insufficient or invalid Ed25519 approvals.

The bootstrap is applied transactionally: the policy head and its genesis
transition record are written together. This removes silent first-policy
activation through ordinary policy creation. It does not remove the need for
a trusted out-of-band genesis ceremony: the initial authority keys and
participant-to-key association must still be established securely. Independent
external witnesses, distributed policy-head proofs and globally trusted time
remain future work.


### Independent policy witnesses (experimental)

The local registry can hold independent Ed25519 witness keys and immutable,
versioned witness-set snapshots with a configurable quorum. Revoking a witness
prevents its inclusion in newly created sets; previously created snapshots
retain the public keys needed to reproduce historical verification.

A witness attestation binds the participant, operation kind (bootstrap or
transition), SHA-256 digest of the exact serialized operation statement,
witness-set version, and validity window. Verification counts distinct valid
signatures only from the selected snapshot. The witnessed activation helpers
require both the authority threshold proof and the independent witness quorum
before applying a bootstrap or policy transition.

Witnesses are only operationally independent if their keys and administration
are controlled outside the participant's authority infrastructure. The local
SQLite registry cannot establish that independence. This alpha also lacks
external transparency logs, cross-node witness-set consensus, trusted
timestamping, and a standard canonical JSON encoding. Witness quorum is an
additional verification gate, not a replacement for authority approval.


### Independent policy witnesses (experimental)

Policy bootstrap and subsequent policy transitions now require two distinct
quorums: the recovery-authority threshold authorizes the policy operation,
and a separately configured witness-set threshold attests to the exact
SHA-256 digest of the serialized bootstrap or transition statement.

Witness identities and Ed25519 public keys are registered separately from
recovery authorities. Versioned witness sets snapshot their membership and
threshold, so later witness revocation does not rewrite historical sets.
Attestations bind the participant, witness-set version, subject type, subject
digest, issue time and expiry. Activation rejects missing witness sets,
subject mismatches, expired attestations and insufficient valid signatures.

The witness registry is still local to one SQLite store. A witness key is
only operationally independent if its controller and signing infrastructure
are genuinely separate from the participant's operator and recovery
authorities. This prototype does not yet provide network witness discovery,
external transparency logs, cross-node consistency proofs, trusted timestamp
services or protection against a compromised local database.


### Policy transparency log (experimental)

Successful policy bootstrap and policy-transition activations are now recorded
in a participant-scoped append-only hash chain in SQLite. Each entry contains
a monotonically increasing sequence, event type, subject SHA-256 digest,
observation timestamp, previous-entry hash and its own SHA-256 hash. The log
entry is written in the same SQLite transaction as the policy-head update.

`listPolicyTransparencyLog(participantId)` exports the local entries and
`verifyPolicyTransparencyLog(participantId)` checks sequence continuity,
previous-hash linkage and each entry digest. The test suite includes a
tampering case that changes a stored timestamp and expects verification to
fail.

This is tamper-evident only relative to a trusted copy of a previously
observed chain head. An administrator able to rewrite the database can
recompute the entire chain. The log is not yet externally witnessed or
replicated, does not provide inclusion proofs or consistency proofs, and
does not by itself prove that an event was truthful or independently observed.


### Policy transparency log (experimental)

Successful policy bootstrap and policy-transition activations are recorded
in a participant-scoped hash chain in SQLite. Each entry contains a
monotonically increasing sequence, event type, subject SHA-256 digest,
observation timestamp, previous-entry hash and its own SHA-256 hash. The log
entry is written in the same SQLite transaction as the policy-head update.

`listPolicyTransparencyLog(participantId)` exports the local entries and
`verifyPolicyTransparencyLog(participantId)` checks sequence continuity,
previous-hash linkage and each entry digest. Tests cover a valid two-entry
chain and detection of a changed stored timestamp.

This is tamper-evident only relative to a trusted copy of a previously
observed chain head. An administrator able to rewrite the database can
recompute the entire chain. The log is not yet externally witnessed or
replicated, does not provide inclusion or consistency proofs, and does not
by itself prove that an event was truthful or independently observed.

### Signed transparency checkpoints (experimental)

The TypeScript prototype can now issue and verify Ed25519-backed checkpoints
for the exact head of a participant's policy transparency log.

A checkpoint statement binds the participant ID, log sequence, log-head SHA-256,
issue time and expiry. Its fixed-field-order serialization is hashed with
SHA-256. A versioned independent witness set signs an attestation over that
digest; verification requires the configured witness quorum, a valid local
transparency chain, and an exact match with the current sequence and head hash.

The public API is in `src/transparency-checkpoint.ts`:

- `signTransparencyCheckpoint()` creates the checkpoint and witness attestation.
- `verifyTransparencyCheckpoint()` verifies the statement, local log and witness quorum.
- `persistTransparencyCheckpoint()` verifies before storing the signed evidence.
- `verifyPersistedTransparencyCheckpoint()` reloads and re-verifies stored evidence.

SQLite stores the statement and complete witness-attestation JSON under the
participant and log sequence. Re-saving identical evidence is idempotent;
conflicting evidence for the same sequence is rejected. A checkpoint cannot
be saved if the referenced sequence and hash are not the current local log
head.

**External anchoring boundary:** signatures are useful as an external anchor
only when the signed checkpoint bytes (or their digest) are copied or
published outside this SQLite database—for example, by independently operated
witnesses, separate participant nodes, or a public transparency endpoint.
This prototype does not publish checkpoints, provide network witness discovery,
trusted timestamps, inclusion/consistency proofs, or protect against a
compromised witness quorum. The local database can still be rewritten; an
external copy is needed to detect whole-database rollback or replacement.
The checkpoint is experimental and is not a normative FEP 0.1 feature.

### Cross-participant checkpoint exchange (experimental)

Signed checkpoints can now be exported as portable JSON envelopes and
verified/imported by another ASTER-CORE node.

The envelope contains:
- the signed checkpoint statement and complete witness attestation;
- the participant's transparency-log entries from sequence 1 through the
  checkpoint sequence, allowing the receiver to independently recompute the
  hash chain and confirm the exact checkpoint head.

The exchange API in `src/transparency-checkpoint.ts` is:

- `exportTransparencyCheckpoint(source, participantId, sequence)` exports a
  previously persisted checkpoint with its complete log prefix.
- `verifyExportedTransparencyCheckpoint(receiver, envelope, now, trustedHead?)`
  validates the envelope, recomputes every log-entry hash, checks the checkpoint
  sequence/head, and verifies the Ed25519 witness quorum against the receiver's
  locally pinned witness-set snapshot.
- `importTransparencyCheckpoint(receiver, envelope, now, trustedHead?)`
  performs the same checks before persisting the remote evidence.
- `getImportedTransparencyCheckpoint(participantId, sequence)` retrieves the
  stored imported envelope from SQLite.
- `verifyImportedTransparencyCheckpoint()` reloads the stored envelope and
  repeats cryptographic and log-proof verification.

The receiver does not need the source participant's local SQLite log. It does
need an independently provisioned witness-set snapshot containing the exact
public keys and threshold referenced by the signed attestation. The local
witness registry is therefore a trust anchor: do not populate it solely from
the untrusted envelope being verified.

A receiver may supply a previously trusted `{ sequence, entryHash }` head.
Verification rejects a checkpoint older than that head, a different hash at
the same sequence, or a longer proof whose entry at the trusted sequence does
not match. This provides a basic rollback/fork check relative to the receiver's
stored trusted head. The caller remains responsible for securely persisting
and advancing that trusted head after successful verification; the prototype
does not silently replace it.

Imports are idempotent for identical envelopes. Different evidence for the
same participant and sequence is rejected rather than overwritten. The full
log prefix is included, so envelope size grows linearly with log length; this
alpha exchange format is intended for small prototype logs, not large-scale
log distribution. It does not yet implement Merkle inclusion/consistency
proofs, network transport, witness discovery, certificate-based key
distribution, or a globally agreed fork-resolution protocol.


### Compact Merkle inclusion proofs (experimental)

The TypeScript consumer now includes standalone RFC-6962-style Merkle
inclusion-proof primitives in src/merkle-transparency.ts. The module
constructs a Merkle root from transparency-log entry hashes, creates an
inclusion proof for a selected leaf, and verifies that proof against a
separately trusted root.

The construction uses domain separation: leaf hashes are computed as
SHA-256(0x00 || entry-hash), while internal nodes use
SHA-256(0x01 || left-child || right-child). This prevents leaf/node
ambiguity. Proofs contain the tree size, zero-based leaf index, entry hash
and logarithmic audit path. Tests cover every leaf across uneven tree sizes
and reject modified leaves, paths, roots and malformed indices.

This is a first compact-proof primitive, not yet a replacement for the
existing cross-participant export envelope. The current exchange still sends
the complete log prefix and independently recomputes its hash chain. The next
integration step is to bind a Merkle root into signed checkpoints and expose
compact inclusion proofs to receivers. Merkle consistency proofs, trusted
root distribution, checkpoint-to-root migration and multi-node fork
resolution remain future work. An inclusion proof establishes membership
under a root; by itself it does not prove that the root is the latest,
globally consistent or honest view of the log.


### Signed Merkle checkpoints and compact cross-node proofs (experimental)

The prototype now adds `src/merkle-checkpoint.ts`, which connects the Merkle
inclusion primitives to the existing independent witness registry. A signed
Merkle checkpoint binds the participant, tree size, transparency-log head
hash, Merkle root and validity window. Its statement digest is attested by
the configured Ed25519 witness quorum.

`createSignedMerkleCheckpoint()` first verifies the local hash chain and
builds a Merkle root over the ordered transparency entry hashes.
`createPortableMerkleInclusionProof()` creates a compact audit path for one
entry under that checkpoint. A receiving node can call
`verifyPortableMerkleInclusionProof()` using its independently provisioned
witness-set snapshot; it does not need the sender's full log prefix.

This is an additive experimental proof format. It does not replace the
existing full-prefix checkpoint exchange, and the Merkle checkpoint is not
yet persisted through the existing checkpoint database API. The receiver
must already trust the witness keys and separately establish trust in the
checkpoint root. Inclusion proves membership under that signed root, not
that the root is the latest or globally consistent view. Merkle consistency
proofs, durable trusted-head management, external root publication and
fork-resolution remain open work.


### Merkle consistency proofs (experimental)

The Merkle transparency module now creates and verifies append-only
consistency proofs between two tree sizes. `createMerkleConsistencyProof`
accepts the complete newer ordered entry-hash list and an older prefix size;
it returns the old and new tree sizes plus the compact proof hashes.
`verifyMerkleConsistencyProof` accepts that proof and the independently
trusted old and claimed new Merkle roots. It reconstructs both roots using
the RFC-6962-style tree split and the module's domain-separated SHA-256
leaf/node hashing, and rejects a proof unless both roots match.

The test suite checks every old/new size pair across tree sizes 1 through 40,
including uneven trees and equal-size trees. Negative cases cover altered
proof hashes, wrong old/new roots, invalid sizes, malformed digests and
non-empty proofs for equal-size trees.

A successful consistency proof means the newer tree is an append-only
extension of the older tree under the supplied roots. It does not prove that
the newer root is the globally latest root, that all participants have seen
it, or that a witness quorum is honest. Those properties require trusted
checkpoint distribution, witness operations and cross-node fork monitoring.
The current API is a standalone cryptographic primitive; automatic inclusion
in signed checkpoint exchange and durable trusted-head advancement remain
integration work.


### Trusted Merkle head registry and fork detection (experimental)

The SQLite consumer now persists one trusted Merkle head per participant in
`fep_trusted_merkle_heads`. A trusted head records the tree size, transparency
log head hash, Merkle root, signed checkpoint envelope and local observation
time. `fep_merkle_head_events` keeps a durable observation history, including
accepted genesis checkpoints, accepted extensions, duplicates, rollbacks,
forks, invalid consistency proofs and concurrent-update conflicts.

The `src/trusted-merkle-head.ts` module exposes
`observeTrustedMerkleCheckpoint()`. It first verifies the checkpoint's
Ed25519 witness quorum against the receiver's independently provisioned
witness-set snapshot. For a participant with no trusted head, it accepts a
valid signed genesis checkpoint without a consistency proof. For subsequent
checkpoints it rejects smaller tree sizes, rejects a different root or log
head at an already trusted size, and requires a valid Merkle consistency proof
from the exact previously trusted size/root to the candidate size/root.
Only after those checks does it advance the SQLite head. The store uses an
`BEGIN IMMEDIATE` transaction and compare-and-swap against the complete prior
head (size, log-head hash and Merkle root) so concurrent observers cannot
silently overwrite a newer accepted state.

Rejected rollback, fork and invalid-proof observations are recorded without
changing the trusted head. Identical checkpoints are idempotent. The API
returns explicit outcomes so callers can distinguish accepted genesis,
accepted extension, duplicate, rollback, fork, invalid consistency evidence
and a concurrent update.

The registry is local state, not distributed consensus. Its database must be
backed up and protected against rollback; a local administrator can rewrite
both the trusted head and its event history. It does not discover peers,
exchange checkpoints over a network, guarantee witness independence, or
resolve a fork globally. A receiver must bootstrap its first trusted head
through an out-of-band trust decision and must independently provision the
witness public keys. A consistency proof only proves append-only extension
relative to that prior trusted root; it does not prove that the candidate is
the globally latest view.


### Distributed trust synchronization messages (experimental)

`src/distributed-trust-sync.ts` defines a transport-neutral message envelope
for exchanging a participant's signed Merkle checkpoint and the consistency
proof from the receiver's previously trusted head. The envelope carries a
message identifier, sender and recipient participant identifiers, send time,
signed checkpoint and optional consistency proof. The factory rejects
malformed timestamps and sender/checkpoint identity mismatches.

A receiving node calls `receiveDistributedTrustMessage()` with its local
SQLite-backed trust store and its own participant identifier. The receiver
checks envelope shape and recipient routing, binds the checkpoint participant
to the claimed sender, verifies the checkpoint witness quorum against its
locally provisioned witness set, and delegates rollback, fork and append-only
consistency checks to the trusted-head registry. Successful genesis and
extension observations advance the durable trusted head; rejected forks,
rollbacks and invalid proofs are recorded in the existing head-event history.
The message itself never supplies or overrides trusted public keys.

The multi-node tests use separate sender and receiver SQLite stores. They
cover genesis exchange, a subsequent append-only extension, wrong recipient,
sender identity mismatch, expired witness attestation, invalid consistency
evidence and malformed message construction. The receiver is provisioned
independently with the sender's witness public key, illustrating the trust
bootstrap requirement.

This is a protocol envelope and receiver workflow, not a network transport.
HTTP endpoints, authentication, replay/idempotency storage for message IDs,
peer discovery, retries, rate limits, privacy policy and a globally agreed
fork-resolution process remain future work. `message_id` is currently an
exchange correlation identifier, not a durable replay-prevention guarantee.
The trusted head remains local state; nodes may independently observe
conflicting signed checkpoints and must preserve evidence for investigation.


### Peer reliability layer (experimental)

`src/peer-reliability.ts` adds a durable SQLite outbox around peer delivery. Enqueue is idempotent on (peer ID, message ID) and rejects reuse of an identifier with a different JSON payload. Workers claim due messages under `BEGIN IMMEDIATE`, with expiring ownership leases. A worker crash leaves the row recoverable after lease expiry; the next worker reclaims it, and exhausted attempts move to the dead-letter state. Delivery is at-least-once: the remote operation must remain idempotent, and this outbox does not replace the receiver's replay protection.

Transient failures are rescheduled with capped exponential backoff and configurable jitter. The per-peer circuit breaker has closed, open and half-open states, permits one half-open probe, and defers queued work while a circuit is open. Non-retryable failures are dead-lettered immediately and do not trip the circuit. Retry attempts are bounded; operators can inspect per-peer pending, in-flight, delivered, dead-letter, attempt and last-success/last-failure metrics through `PeerReliability.metrics(peerId)`.

Minimal usage:

```ts
const store = new PeerReliabilityStore("./peer-outbox.sqlite");
const reliability = new PeerReliability(store, {
  maxAttempts: 8,
  baseDelayMs: 1_000,
  maxDelayMs: 60_000,
  jitterRatio: 0.2,
  circuitFailureThreshold: 3,
  circuitResetMs: 30_000
});
reliability.enqueue(peerId, message.message_id, message);
await reliability.processOne(workerId, async (peer, payload, messageId) => {
  await sendToPeer(peer, JSON.parse(payload), messageId);
});
```

The reliability tests cover bounded exponential backoff and jitter, per-peer circuit transitions, a single half-open probe, persistent retry across database reopen, worker-crash lease recovery, per-peer metrics, and non-retryable dead-letter handling. The queue and delivery outcomes persist in the local SQLite database. Circuit-breaker state is currently process-local and resets after a process restart; the durable outbox and lease recovery remain authoritative for message recovery. This alpha implementation is single-host SQLite, not a distributed queue across network filesystems. Use a SQLite-consistent backup procedure and secure the database as trust metadata. It does not provide exactly-once remote delivery, global peer ordering, peer discovery, or automatic operator replay of dead-lettered messages.


### Peer observability and governance (experimental)

`src/peer-observability.ts` adds an operator-facing governance view over the durable peer outbox:

- `PeerGovernance.inspectPeer(peerId)` classifies a peer as healthy, degraded or silent and reports the reasons, queue metrics and last audited activity.
- `inspectAll()` and `summary()` expose per-peer health and aggregate pending, in-flight, delivered, dead-letter and attempt totals.
- Configurable thresholds cover silence age, pending backlog, dead letters and recent failures. An open circuit is always a degradation signal. Defaults are 15 minutes silent, 25 pending messages, one dead letter and a five-minute failure window.
- `evaluate()` persists incident transitions; repeated evaluations do not duplicate an unchanged incident. When a peer returns to healthy, its open incident is resolved and retained in history.
- `incidents()`, `deadLetters()` and `audit()` expose operator history and evidence.
- `retryDeadLetter(peerId, messageId)` manually requeues a dead letter, resets its attempt counter and writes an audit event. It does not bypass normal retry, circuit-breaker or delivery checks.

The `fep_peer_audit` and `fep_peer_incidents` SQLite tables persist delivery decisions, circuit-open deferrals, manual replays and health transitions. Audit records are append-only through this API, but the local database administrator can still alter the database; this is operational traceability, not externally witnessed tamper-proof evidence.

A peer is considered silent when it has no audited activity or its last audited activity is older than the configured silence threshold. Health is derived from local outbox and audit evidence only: it is not an active network probe and does not prove that a remote peer is reachable. The circuit-breaker state remains process-local, so its open state may reset on restart; durable audit records preserve the observed decisions, not a fully restorable breaker state.

Example:

```ts
const governance = new PeerGovernance(store, {
  thresholds: { silentAfterMs: 15 * 60_000, pendingWarning: 25, deadWarning: 1, failureWindowMs: 5 * 60_000 }
});
const network = governance.summary();
const peers = governance.inspectAll();
const newIncidents = governance.evaluate();
const dead = governance.deadLetters();
governance.retryDeadLetter(dead[0].peerId, dead[0].messageId);
```

Tests cover silent and degraded classification, aggregate metrics, incident creation and recovery, durable retry/circuit/delivery audit events, and operator-triggered dead-letter replay. This remains an experimental single-host SQLite governance layer, not a distributed monitoring service or a consensus-based health oracle.


### Peer governance API and operator console (experimental)

`src/peer-governance-server.ts` exposes the peer governance store through a separate authenticated HTTP service and a small browser console.

Start the service with an explicitly provisioned operator secret (at least 32 UTF-8 bytes):

```ts
import { PeerGovernance } from "./peer-observability.js";
import { createPeerGovernanceServer, listenPeerGovernanceServer } from "./peer-governance-server.js";

const governance = new PeerGovernance(store, { reliability });
const server = createPeerGovernanceServer(governance, {
  operatorToken: process.env.ASTER_PEER_OPERATOR_TOKEN!
});
const address = await listenPeerGovernanceServer(server, { host: "127.0.0.1", port: 8787 });
console.log(`Peer console: http://${address.host}:${address.port}/peer-governance`);
```

Bootstrap operator and administrator tokens must come from a secret manager or protected process environment; do not commit them, put them in URLs, or embed them in static HTML. The first initialization stores only SHA-256 digests of the high-entropy bearer tokens in `fep_peer_credentials` in the same SQLite database as the peer outbox. The raw bootstrap token is never written to SQLite. The `fep_peer_security_meta` initialization marker prevents old environment values from re-seeding credentials after rotation or revocation. Once initialized, the database is authoritative for credential state across restarts. The console asks the operator to enter a token and keeps it in page memory only. It identifies the authenticated principal through `GET /peer-governance/api/auth`; administrator-only rotation and revocation controls are shown only for administrator sessions, while the API independently enforces RBAC. A replacement token is displayed once after explicit confirmation. Save it in your secret manager immediately. Use HTTPS and a secure access gateway before exposing the service beyond loopback.

Configure distinct principals with `operatorId`, `adminToken`, `adminId`, or the explicit `credentials` list. Bootstrap may use the legacy `operatorToken` plus optional administrator settings, or a credentials-only list. Each operator ID must map to exactly one role; multiple active tokens for the same ID and role are supported. The active credential registry is bounded (1,000 entries by default, configurable up to 10,000). `credentialTtlMs` sets the lifetime for newly bootstrapped and rotated tokens (90 days by default; configurable from one minute to two years). Expired and revoked credentials are rejected on every authentication attempt. Operators may inspect governance data and replay dead letters; administrators inherit those permissions and may rotate or revoke credentials for a known operator identity. Rotation can renew an expired or previously revoked identity without reactivating its old tokens. Rotation is an authenticated POST to `/peer-governance/api/tokens/rotate` with exactly `{"operatorId":"alice"}`. The replacement is generated server-side from 32 cryptographically random bytes, returned once, and immediately invalidates all prior active tokens for that identity. Revocation is an authenticated POST to `/peer-governance/api/tokens/revoke` with the same body shape. Both changes and their audit records are committed in the same SQLite transaction. The last active administrator identity cannot be revoked. Store a replacement secret securely before closing the response. Dead-letter replay and credential lifecycle audit entries include the authenticated actor identity and role.

Authenticated routes require `Authorization: Bearer <operator-token>`:

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/peer-governance/api/auth` | Authenticated principal ID and role (no credential material) |
| GET | `/peer-governance/api/summary` | Aggregate health and queue totals |
| GET | `/peer-governance/api/peers` | Per-peer health, reasons and circuit metrics |
| GET | `/peer-governance/api/incidents?peerId=...` | Incident history |
| GET | `/peer-governance/api/audit?peerId=...&limit=100` | Audited reliability and operator decisions |
| GET | `/peer-governance/api/dead-letters?peerId=...` | Dead-letter queue |
| POST | `/peer-governance/api/dead-letters/retry` | Manually requeue one dead letter (operator or administrator) |
| POST | `/peer-governance/api/tokens/rotate` | Administrator-only persistent token rotation; replacement shown once |
| POST | `/peer-governance/api/tokens/revoke` | Administrator-only persistent revocation of all active tokens for an identity |
| GET | `/peer-governance` | Browser operator console |

The retry endpoint accepts exactly `{"peerId":"...","messageId":"..."}` as JSON. It rejects unauthenticated calls, weak server tokens, media types other than `application/json` (parameters such as `charset` are allowed), extra fields, oversized bodies and invalid identifiers. Known routes return 405 for unsupported methods; unknown routes return 404. Unexpected internal exception text is not returned to clients. Replay is a state transition, not direct delivery: the item returns to pending and is processed through the existing retry and circuit-breaker path. Each accepted replay creates a durable audit record.

Security properties and boundaries:

- Bearer credentials are SHA-256 digested and compared in constant time. The API returns no governance data before authentication. The console HTML itself is public but contains no data or secret. Role checks are enforced server-side; an operator cannot call the token-rotation route.
- The server binds to loopback by default. Keep it on loopback unless a separately secured reverse proxy, TLS termination, network policy and operator identity/access controls are in place.
- Responses disable caching and set `nosniff`, `no-referrer` and anti-framing headers. JSON media types are matched exactly rather than by a permissive prefix; unexpected internal exception text is replaced with a stable generic error code. The console uses DOM text nodes for returned data rather than injecting peer-controlled strings as HTML.
- Request bodies are bounded (4 KiB default, configurable up to 64 KiB); audit limits are bounded to 1,000 entries. A fixed-window in-memory limiter is applied per remote address and authenticated token (60 requests/minute by default; configurable). Unauthenticated requests are also throttled by remote address. Rate-limit state is bounded and returns HTTP 429 with Retry-After.
- A bearer token is a shared secret: anyone holding it has the permissions of its configured principal. Protect it as a credential. The database stores SHA-256 digests only; this is appropriate for 256-bit random tokens, not for human passwords. Credential digests, expiry and revocation timestamps persist in SQLite across restarts. Startup secrets seed the registry only once; changing environment variables later does not replace persisted credentials. Rotation and revocation are transactional with their local audit event. Expiry is enforced at authentication time. There is no refresh-token flow, self-service enrollment, multi-factor authentication, or automatic secret-manager synchronization.
- The console is a lightweight operational view, not a production-grade SIEM or multi-tenant control plane. Identity is a configured local operator ID, not an externally verified human or federated identity. Attribution is recorded in the same SQLite audit database and is not tamper-proof against database administrators. The limiter is per-process, not shared across replicas, and can be bypassed by changing source addresses or restarting the process. Health remains based on local queue/audit observations, and circuit-breaker state remains process-local.

The HTTP/security tests additionally cover operator/admin separation, rejection of mixed-role identities, administrator token rotation and revocation, persistence across database reopen and server restart, non-resurrection of old bootstrap secrets, expiry enforcement, atomic rollback when audit persistence fails, protection of the last administrator, explicit multi-principal bootstrap, per-operator action attribution, fixed-window throttling, Retry-After, oversized request bodies, weak/duplicate credentials, and bounded credential/limiter configuration. Operational limits: SQLite credentials persist only when the application reuses the same durable database file; `:memory:` databases remain process-local. Protect the database and its WAL/SHM files with restrictive filesystem permissions and encrypted storage/backups appropriate to the host. A database administrator can still replace credential digests or edit revocation timestamps; SQLite is not a tamper-proof secret vault. If all administrator credentials expire or are revoked while operator credentials remain active, the service can still start but administrator-only lifecycle actions are unavailable. If every credential expires or is revoked, startup fails closed. Recovery then requires trusted offline database maintenance; there is intentionally no unauthenticated HTTP recovery route. Credential history rows are retained for auditability and currently have no automatic retention cleanup. The rate limiter and circuit-breaker state remain process-local. The service remains an alpha, single-process local control plane: use a hardened identity-aware gateway, TLS, centralized secret management, network controls and external audit export before production or multi-replica deployment.

### Peer audit integrity v2 (experimental)

`PeerReliabilityStore` now migrates the existing `fep_peer_audit` table in place and adds a monotonic `chain_seq`, `prev_hash` and `event_hash` to every audit row. The first entry links to 64 zeroes. Each subsequent SHA-256 digest covers a versioned canonical JSON representation of the sequence, SQLite row ID, peer/message identifiers, event name, exact stored detail JSON, timestamp and previous digest. New writes append to this chain; existing legacy rows are backfilled once in ascending row-ID order. A partially migrated chain fails closed and requires offline inspection.

Every store initialization verifies the complete chain before the store is usable. Verification detects changed event fields, changed detail payloads, broken links, missing interior rows, duplicate or reordered sequence values and a head that differs from a separately provisioned expected checkpoint. The store exposes `verifyAuditIntegrity(expectedHeadHash?)`, `exportAuditBundle()` and the offline `verifyPeerAuditBundle(bundle, expectedHeadHash?)` verifier. The authenticated operator API exposes the portable bundle at `GET /peer-governance/api/audit/export`.

Example:

```ts
import { PeerReliabilityStore, verifyPeerAuditBundle } from "./peer-reliability.js";

// Provision this value independently, not from the SQLite database being checked.
const store = new PeerReliabilityStore("./peer-outbox.sqlite", {
  expectedAuditHeadHash: process.env.ASTER_PEER_AUDIT_TRUSTED_HEAD
});
const bundle = store.exportAuditBundle();
const result = verifyPeerAuditBundle(bundle, process.env.ASTER_PEER_AUDIT_TRUSTED_HEAD);
if (!result.valid) throw new Error(result.reason);
```

The export includes all ordered entries plus a checkpoint containing the chain size, head hash and SHA-256 digest of the complete portable export payload. A verifier can validate the bundle without access to the source SQLite database. The checkpoint must then be anchored outside the database: for example, publish `{treeSize, headHash, exportDigest, exportedAt}` to a separately administered append-only transparency log, immutable/WORM object storage, or an independently controlled witness service. Retain the signed receipt and distribute the trusted head to recovery systems. On restart, provision the last trusted `headHash` through a protected deployment secret/configuration channel as `expectedAuditHeadHash`; compare the export digest when validating a retained export. Advance the trusted checkpoint only after independent verification and durable receipt of the new anchor. Do not store the only copy of the trusted head in the same SQLite file.

### Peer audit Merkle anchoring v1 (experimental)

PeerAuditTransparencyService now connects the peer audit chain to the existing ASTER Merkle checkpoint and witness primitives without reusing the policy-event journal. Each configured peer gets a separate namespace (peer-audit:<peerId>) and a dedicated fep_peer_audit_merkle_log in the SqliteSyncStore database. Each source audit event is represented by its already-verified SHA-256 chain digest; the dedicated transparency row is then chained independently and its entry hash becomes a Merkle leaf input. Source events are appended idempotently. A transparency log ahead of the source, a mismatched audit sequence/hash, or a broken transparency chain fails closed.

The service reuses createSignedMerkleCheckpoint, createMerkleConsistencyProof, createMerkleInclusionProof, verifyMerkleInclusionProof, verifyMerkleConsistencyProof and observeTrustedMerkleCheckpoint. Checkpoints are signed by the configured Ed25519 witness quorum. Publication bundles contain a complete set of inclusion proofs for the checkpointed entries plus a consistency proof from the previously trusted tree size. The existing fep_trusted_merkle_heads registry is reused with the namespaced participant ID, so rollback, same-size forks, invalid extensions and concurrent updates use the existing trusted-head controls.

An independent receipt publisher is injected through PeerAuditExternalPublisher. Its publish(payload) method must durably publish the exact publication payload and return an Ed25519-signed receipt binding the publisher ID, participant namespace, publication digest, tree size and Merkle root. Its fetchLatest(participantId) method must return the latest durably published bundle. The publisher public key is pinned in service configuration; the witness public keys and threshold are provisioned in the SqliteSyncStore under the same peer-audit namespace. The service verifies the external receipt signature and digest before accepting a publication. The repository provides this transport contract and test publisher; a deployment must supply its independently operated receipt service/adapter. The mock test publisher is not an external production witness.

Example setup (the witness set and publisher key must be provisioned independently before starting the API):

```ts
const auditTransparency = new PeerAuditTransparencyService(peerReliabilityStore, merkleStore, {
  peerId: "peer:community-a",
  witnessSetVersion: "audit-witness-v1",
  witnesses: [{ witness_id: "audit-w1", private_key: witnessPrivateKey }],
  publisherId: "aster-external-receipt-service",
  publisherPublicKeyPem: pinnedPublisherPublicKey,
  publisher: independentReceiptPublisher
});
const server = createPeerGovernanceServer(governance, {
  operatorToken, adminToken, auditTransparency
});
// listenPeerGovernanceServer awaits external receipt synchronization before binding.
await listenPeerGovernanceServer(server);
```

Authenticated operator API:
- GET /peer-governance/api/audit/transparency/status — peer-scoped source/log counts and trusted head.
- GET /peer-governance/api/audit/transparency/proof?sequence=1 — inclusion proof, signed checkpoint and external receipt for an anchored audit sequence.
- POST /peer-governance/api/audit/transparency/publish — administrator-only publication to the configured external receipt service.
- POST /peer-governance/api/audit/transparency/verify — administrator-only verification and acceptance of a received external publication.

At server listen time, startup synchronization first verifies and catches up the source audit events, fetches the latest bundle from the independent publisher, validates its signed checkpoint, receipt, complete inclusion-proof set and local Merkle prefix, then advances the persisted trusted head using the consistency proof. If a previously trusted head exists but the external receipt service is unavailable, startup fails closed. If the external publisher has a newer checkpoint than the locally held trusted head, it is accepted only with a valid append-only consistency proof. Loss of the local trusted-head database followed by receipt of a non-genesis checkpoint currently requires offline recovery/re-establishment of the trust anchor; it is not silently treated as a fresh TOFU event.

The service currently materializes full audit exports and complete inclusion-proof sets in memory. It is an experimental single-host SQLite adapter; it does not yet provide batching, streaming proofs, a production HTTP publisher implementation, witness gossip, independent key rotation automation or multi-region consensus. Keep private witness keys outside SQLite and outside the API process where practical (for example, through an HSM-backed signer adapter). A signed checkpoint proves a committed tree state, not the truth of the underlying audit event. The independent receipt service and its storage must be operated separately from the peer's SQLite databases for the external anchor to provide meaningful rollback and split-view detection.

Security boundary: a local hash chain is tamper-evident, not tamper-proof. An attacker who can rewrite the complete database can recompute every hash. Deleting the final rows and restoring an older database snapshot is indistinguishable from a legitimate older state unless an independently held checkpoint is checked. A local administrator can also alter the database and its local metadata. External anchoring, independent witnesses, protected checkpoint distribution, encrypted backups and monitoring for divergent heads are required to detect rollback or split views. Hashes provide integrity, not confidentiality or proof that an event was truthful. The migration establishes a cryptographic baseline for pre-existing rows; it cannot prove that legacy history was not altered before migration. This remains an experimental single-host SQLite implementation, not a production audit ledger or a consensus service.

## Independent Peer Audit Receipt Service (experimental)

`src/peer-audit-receipt-http.ts` provides a concrete HTTPS adapter for the existing `PeerAuditExternalPublisher` contract and a reference receipt receiver.

The receiver exposes:
- `POST /v1/publications` — validates a publication, its complete inclusion-proof set and the signed Merkle checkpoint against the configured witness registry/threshold; stores the payload and Ed25519 receipt durably.
- `GET /v1/participants/{participant_id}/latest` — returns the latest durable publication for a participant, or `{"publication":null}`.

The publisher uses HTTPS with mutual TLS (client certificate and private key), a pinned CA bundle, a bearer token, bounded response sizes, request timeouts and bounded exponential retry for transient failures. Non-2xx client errors are not retried. The receiver requires an authorized client certificate whose SHA-256 fingerprint is in `allowedClientFingerprints`, in addition to the bearer token. Deploy it behind a TLS endpoint with client-certificate verification; do not terminate TLS at an untrusted intermediary.

The receiver uses SQLite WAL and FULL synchronous mode. A repeat publication with the same participant, tree size and digest returns the original receipt; a different digest at the same size is rejected as a split view. Smaller/replayed heads are rejected. Larger heads require a valid consistency proof from the previously stored head. Checkpoint witness verification uses the configured ASTER witness set and its threshold, so a single witness signature is not sufficient when the set threshold is higher.

Example client wiring:

```ts
import { HttpPeerAuditExternalPublisher } from "./peer-audit-receipt-http.js";

const publisher = new HttpPeerAuditExternalPublisher({
  baseUrl: process.env.ASTER_RECEIPT_URL!,
  publisherId: process.env.ASTER_RECEIPT_PUBLISHER_ID!,
  bearerToken: process.env.ASTER_RECEIPT_TOKEN!,
  ca: readFileSync(process.env.ASTER_RECEIPT_CA_FILE!, "utf8"),
  cert: readFileSync(process.env.ASTER_RECEIPT_CLIENT_CERT_FILE!, "utf8"),
  key: readFileSync(process.env.ASTER_RECEIPT_CLIENT_KEY_FILE!, "utf8"),
  timeoutMs: 5000,
  maxAttempts: 3
});
// Inject this object as PeerAuditTransparencyOptions.publisher.
```

Example receiver wiring:

```ts
import { createPeerAuditReceiptServer } from "./peer-audit-receipt-http.js";

const server = createPeerAuditReceiptServer({
  publisherId: process.env.ASTER_RECEIPT_PUBLISHER_ID!,
  bearerToken: process.env.ASTER_RECEIPT_TOKEN!,
  tls: {
    key: readFileSync(process.env.ASTER_RECEIPT_SERVER_KEY_FILE!, "utf8"),
    cert: readFileSync(process.env.ASTER_RECEIPT_SERVER_CERT_FILE!, "utf8"),
    ca: readFileSync(process.env.ASTER_RECEIPT_CLIENT_CA_FILE!, "utf8")
  },
  allowedClientFingerprints: process.env.ASTER_RECEIPT_CLIENT_FINGERPRINTS!.split(","),
  receiptPrivateKeyPem: readFileSync(process.env.ASTER_RECEIPT_SIGNING_KEY_FILE!, "utf8"),
  witnessStore: merkleStore,
  database: process.env.ASTER_RECEIPT_DB_FILE!
});
server.listen(9443, "127.0.0.1");
```

Keep the receipt signing key, TLS keys, witness private keys and bearer token outside the repository and protect them with a secret manager or HSM-backed deployment. Back up the receiver SQLite database consistently, including WAL state. The reference receiver is single-process and single-database; it does not provide replication, multi-region consensus, witness gossip, automated key rotation or a hosted deployment. The mTLS allowlist and bearer token are independent controls, not a substitute for network segmentation, rate limiting at the edge, operational monitoring or security review. No production service is deployed by this repository change.


## Independent Peer Audit Receipt Operators v1

The HTTP receiver is now deployable as a standalone process. The deployment kit is under `deployment/peer-audit/`:

- `operator-a.example.json` and `operator-b.example.json` are separate operator identities, databases, TLS server certificates, receipt-signing keys and token files. Copy one to each operator's private `config/operator.json`; the paths `secrets/...` and `data/...` are resolved from the deployment root (the parent of `config/`). Never share the data or secret directories between operators.
- `compose.yaml` is a hardened single-operator container template. Deploy the same template independently on two separately administered hosts (different cloud accounts/providers and backup domains); running both Compose projects on one host is only a rehearsal, not proof of operator independence.
- `generate-ed25519-identity.sh` creates an Ed25519 private/public key pair without overwriting existing material. Generate each witness and each receipt-operator key on the machine/person that owns it. Distribute public keys only.
- `rotate-mtls-certificate.sh` creates a new 90-day certificate and prints its SHA-256 fingerprint. It accepts one constrained `DNS:` or `IP:` SAN value, rejects newline/extension injection and refuses to overwrite existing rotation material. Rotation is overlap-based: add the new fingerprint to the receiver allowlist, deploy and test the new client/server certificate, then remove the old fingerprint. Keep the CA private key offline.
- `src/peer-audit-receipt-server.ts` loads a strict operator config, initializes the persisted witness registry once, and refuses a mismatch between configured and already-persisted witness IDs, keys or threshold.
- `QuorumPeerAuditExternalPublisher` fans publication out to independent operators. A write requires the configured number of durable acknowledgements **and** the pinned primary operator. A read requires quorum, verifies every member receipt against that operator’s separately pinned Ed25519 public key, and compares tree size, root and exact publication digest; null-vs-present and any divergence fail closed.
- The receiver exposes authenticated/mTLS-protected `GET /healthz`, `GET /v1/monitor` and `GET /v1/alerts?limit=100`. It bounds request/header timeouts and body size, and rejects duplicate or non-monotonic audit-sequence mappings before signing a receipt. Stale replays, same-size split views and invalid extensions are persisted as security events for external alerting.
- Delivery completion, retry scheduling, circuit-open deferral and manual dead-letter replay are committed atomically with their corresponding audit events. Manual replay and the authenticated operator-attribution event share one transaction, so an audit-write failure rolls back the replay.

### Witness and key custody

The example policy uses a 2-of-3 Ed25519 witness threshold and an explicit `participantIds` allowlist. Add each participant namespace deliberately; the server does not silently trust arbitrary participant IDs. Each operator stores the same immutable public witness set in its own SQLite database; private witness keys must remain with their respective independent custodians and must never be mounted into either receipt-operator container. The publisher operator's Ed25519 receipt key is a separate identity from every witness key and from its TLS key. The TLS key is only for channel authentication; the receipt key signs durable receipt statements.

For witness rotation, provision new public keys under new versioned witness IDs (for example `witness-a-2027`) as a new immutable witness-set version on both operators and add the relevant participant namespaces to `participantIds`, have the new custodians sign a test checkpoint, verify the threshold on both services, then switch checkpoint producers to the new version. Retain old public witness sets for historical receipt verification. Never overwrite an existing witness key or mutate an existing set version. Receipt-signing key rotation requires a new publisher identity/key pin and a planned transition; do not silently replace the key behind an existing publisher ID because old durable receipts are still signed by the previous key.

### Two-operator deployment

1. Build the image from `prototypes/fep-typescript-consumer/Dockerfile` on each operator host. Create private `config`, `secrets` and `data` directories; copy the selected example into `config/operator.json`; ensure the mounted data directory is writable and secret files are readable by container UID/GID 10001. Keep secrets non-world-readable (for example, owner 10001 with mode 0600, or a dedicated group with mode 0640).
2. On each host, generate its own receipt Ed25519 key and server TLS key/certificate. Generate each witness key on its own custodian host. Copy only witness public keys to both operators.
3. Issue a separate CA and publisher client certificate for each operator trust domain. Each operator uses its own CA to sign its server certificate and the client certificate it accepts; configure the corresponding CA/client certificate/key on that operator's HTTP publisher client. Install only that operator-specific client fingerprint in its allowlist. Give each operator a distinct high-entropy bearer token. Keep each CA private key offline and separate.
4. Copy the appropriate example JSON into `config/operator.json`, replace every placeholder, and verify that `publisherId`, database path, signing key, TLS key/cert, token and allowed fingerprint are unique and correct for that operator.
5. Start the service independently with `docker compose -f deployment/peer-audit/compose.yaml up -d --build`. The Compose default publishes only on host loopback (`127.0.0.1`); configure `ASTER_RECEIPT_BIND` to a publisher-reachable host interface when remote access is required, and enforce a host/provider firewall allowlist. Do not bind to `0.0.0.0` without that perimeter. Bind the service directly to the network path where Node terminates mTLS; do not terminate client TLS at a proxy and forward unauthenticated traffic.
6. Configure the orchestrator with two `HttpPeerAuditExternalPublisher` instances and wrap them in `QuorumPeerAuditExternalPublisher({ members, quorum: 2, primaryPublisherId: "receipt-operator-a" })`. Pin the primary operator's Ed25519 public key in `PeerAuditTransparencyService`. A 2-of-2 deployment intentionally stops writes and trusted-head recovery if either operator is unavailable; increasing to 2-of-3 requires a third independent operator, not a second process on either host.
7. Monitor `/healthz` and `/v1/monitor` from an authenticated monitoring network. Poll `/v1/alerts` and send every new `split_view`, `stale_replay` or `invalid_extension` event to an external alerting system. Alert on quorum loss, SQLite integrity degradation, stale last receipt, certificate expiry and backup age.

### Backup and restore

Use the online SQLite backup API rather than copying a live database file while WAL writes are active. The CLI uses Node's `node:sqlite` backup primitive, verifies `PRAGMA integrity_check`, refuses to overwrite a destination, and supports:

```sh
node dist/peer-audit-sqlite-ops.js backup /run/aster/data/operator.sqlite /secure-backups/operator-2027-01-01.sqlite
node dist/peer-audit-sqlite-ops.js check /secure-backups/operator-2027-01-01.sqlite
node dist/peer-audit-sqlite-ops.js restore /secure-backups/operator-2027-01-01.sqlite /run/aster/data/operator-restored.sqlite
```

Restore to a new path, verify integrity, stop the service, preserve the pre-restore database for forensic review, then perform a controlled cutover. Backups must be encrypted, access-controlled, copied to an independent failure domain, retained immutably where possible and regularly restore-tested. A backup is not an independent trusted head: after restore, compare the operator's latest receipt against the other independent operator and fail closed on disagreement.

### Validation and limitations

Tests exercise the quorum policy, split-view rejection, quorum outage, online backup/restore and two separately spawned HTTPS receipt-server processes with independent certificates, Ed25519 receipt keys, bearer tokens and SQLite files. The process test restarts one operator and verifies that its durable head survives. Security alerts for stale replay and same-size split-view are checked through the protected monitoring endpoints.

This is still a reference deployment kit, not an operated service or a consensus protocol. The repository cannot create cloud accounts, issue trusted production certificates, establish legal/operational independence, configure external alert delivery, or verify off-host backup custody. SQLite remains single-writer per operator; there is no cross-operator consensus, automatic witness gossip, automated certificate/key rotation controller, or independent third-party audit. Complete an external security review and a real two-provider deployment exercise before production claims.


### Two-provider production deployment plan

The approval-gated production architecture, network and DNS design, certificate and key custody, provider-separated secrets, storage, immutable off-site backups, monitoring/alerting, disaster-recovery playbooks and staging acceptance tests are documented in [PRODUCTION-DEPLOYMENT-PLAN.md](../../deployment/peer-audit/PRODUCTION-DEPLOYMENT-PLAN.md). This is a plan only: no cloud resources, DNS records, certificates, secrets, hosts or monitoring services have been provisioned. Decisions D1–D16 in that plan require explicit approval before infrastructure work. The initial proposed 2-of-2 quorum deliberately fails closed if either provider is unavailable.


### Cloud pair and network strategy evaluation

Added [`deployment/peer-audit/CLOUD-PAIR-AND-NETWORK-EVALUATION.md`](../../deployment/peer-audit/CLOUD-PAIR-AND-NETWORK-EVALUATION.md), comparing AWS + Azure, AWS + GCP and Azure + GCP, plus public end-to-end mTLS, site-to-site IPsec VPN and dedicated private connectivity. It includes an indicative budget envelope, cost sensitivities, operational-independence requirements, risks, dependencies and approval gates. It is decision support only: no provider is selected, no infrastructure is provisioned or modified, and production deployment remains unauthorized.
