# FEP 0.2 — Interoperability and Negative Test Plan

**Status:** Required test plan; execution evidence is not implied by this document.

## Release gates

A release candidate is not conformant until all applicable cases below pass in two independently implemented verifiers and two independently operated participant origins.

## Test matrix

| ID | Area | Test | Expected result |
|---|---|---|---|
| REC-01 | Record | Valid record with integer revision | Schema accepted |
| REC-02 | Record | Missing revision in signed v0.2 record | Rejected |
| REC-03 | Record | Revision is zero, negative or non-integer | Rejected |
| REC-04 | Record | Revision exceeds the safe-integer maximum (`2^53 - 1`) | Rejected by schema and all verifiers |
| JSON-01 | Parsing | Duplicate member at root or nested level | Rejected before digest |
| JSON-02 | Parsing | Invalid UTF-8, invalid Unicode or non-finite number | Rejected |
| JSON-03 | Parsing | Shared malformed JSON corpus: non-finite constants and trailing JSON values | Rejected consistently |
| JSON-04 | Parsing | Unpaired high/low Unicode surrogates in JSON strings | Rejected; valid surrogate pairs accepted |
| JSON-05 | Parsing | Numeric overflow to non-finite/out-of-range runtime value | Rejected consistently by Node, Python and Go |
| B64-01 | Encoding | Shared Base64URL corpus: padding, alphabet, impossible length and non-canonical trailing bits | Rejected consistently |
| UTF8-01 | Encoding | Shared valid and invalid UTF-8 byte sequences | Strict decode / reject invalid bytes |
| JCS-01 | Canonicalization | Published canonical record vector | Exact canonical bytes |
| JCS-02 | Canonicalization | Shared number-formatting vectors: decimal rounding, exponent and trailing zero | Exact RFC 8785 output |
| JCS-03 | Canonicalization | Shared Unicode key-order and string-escaping vectors | Exact RFC 8785 output |
| JCS-04 | Canonicalization | IEEE 754 negative zero, exponent thresholds and safe-integer boundary | Exact RFC 8785 output |
| JCS-05 | Canonicalization | Non-finite numeric overflow during parsing/canonicalization | Rejected by Node and Python |
| DIG-01 | Digest | Published record digest vector | Exact SHA-256/base64url match |
| JWS-01 | Signature | Valid Ed25519 compact JWS | Signature verifies |
| JWS-02 | Signature | One-byte mutation in record or JWS | Invalid |
| JWS-03 | Signature | Wrong key, algorithm or malformed segment | Invalid |
| JWS-04 | Header | Unknown protected header or jku, x5u, jwk, crit, b64 | Rejected |
| JWS-05 | Claims | Unknown claim or missing required claim | Rejected |
| JWS-06 | Claims | Boolean, fractional or unsafe-integer iat | Rejected |
| BIND-ISS-01 | Binding | Wrong issuer | Rejected |
| BIND-SUB-01 | Binding | Wrong subject | Rejected |
| BIND-PUB-01 | Binding | Wrong publisher ID | Rejected |
| BIND-REV-01 | Binding | Wrong revision | Rejected |
| BIND-DIG-01 | Binding | Wrong record digest | Rejected |
| KEY-KID-01 | Key selection | Unknown kid | Rejected |
| KEY-01 | Lifecycle | Active key within validity interval | Eligible |
| KEY-02 | Lifecycle | Retired key within validity interval | Verify only; never sign |
| KEY-03 | Lifecycle | Revoked key, including cached key | Revoked; never valid |
| KEY-04 | Lifecycle | Key before not-before or after not-after | Expired |
| KEY-05 | Lifecycle | Unknown kid in fresh JWKS | Unknown key |
| KEY-06 | Lifecycle | Expired JWKS cache and failed revalidation | Unavailable |
| KEY-07 | JWKS | Private member d or unknown member | Schema/profile rejection |
| KEY-OUT-01 | Conformance | Shared valid, unknown, revoked, expired, unavailable and invalid key-state fixtures | Identical outcome in Node and Python |
| KEY-OUT-02 | Conformance | Retired key within validity interval | `valid` for verification; signing remains prohibited |
| KEY-OUT-03 | Conformance | Revocation marker without a valid status transition | `revoked_key` |
| KEY-OUT-04 | Conformance | Invalid validity interval or malformed timestamp | `invalid` |
| BIND-CORPUS-01 | Conformance | Shared proof-binding negative corpus | Node and Python reject every invalid case |
| GO-VEC-01 | Independent verifier | Published Ed25519/JWS vector and record digest | Go verifier accepts the valid vector |
| GO-KEY-01 | Independent verifier | Shared key-outcome corpus | Go produces the same outcome for every case |
| GO-BIND-01 | Independent verifier | Shared proof-binding negative corpus | Go rejects every invalid mutation |
| RUNNER-01 | Evidence | Multi-verifier suite execution | Machine-readable report records each suite outcome and fixture hashes |
| API-01 | API | Public record list | Public references only |
| API-02 | Visibility | Unlisted record | Absent from list |
| API-03 | Visibility | Restricted record | Not exposed |
| API-04 | API | Record retrieval with valid proof | Complete envelope |
| API-05 | Cache | Proof changes but record body does not | ETag changes |
| API-06 | Errors | Each documented error status | Required error envelope |
| COMP-01 | Compatibility | Existing FEP 0.1.1 fixture/client | Unchanged behavior |
| FED-01 | Federation | Participant A record verified by independent B | Valid |
| FED-02 | Federation | Different implementation verifies same fixture | Same outcome |

## Current verifier coverage

A bidirectional cross-participant harness generates fresh Ed25519 key pairs at runtime for two distinct participant identities. The Node participant signs a record that the Python participant verifies; the Python participant then signs its own record, which Node verifies. Private keys remain in process memory and are neither committed nor written to fixtures. This is a local cross-runtime exchange through a subprocess boundary. A separate HTTP integration harness now starts two independent localhost HTTP origins, exposes the documented discovery, JWKS, public-list and signed-record routes, retrieves each participant's resources over HTTP, and verifies each fetched proof with both Node and Python implementations. The localhost harness uses ephemeral keys and ports. It is not a production HTTPS, DNS, SSRF, independent-operator or deployment test, and it does not claim to satisfy the release gate for two independently operated origins.

The HTTP harness checks the discovery profile advertisement, same-origin JWKS URL, JWKS cache max-age ceiling, public record-list shape, record URL origin and proof profile before verifying signatures. It also rejects a modified record body, a tampered compact-JWS signature, a mismatched issuer, an unknown `kid`, a revoked key and a key outside its validity interval. Its cache-policy checks exercise reuse within freshness, fail-closed behavior when revalidation fails after expiry, replacement of an active key by a revoked key after successful revalidation, and rejection of `max-age` above 300 seconds. These are deterministic in-process policy tests, not tests against a production HTTP cache or intermediary. A separate local HTTP fault server also exercises 503 with `Retry-After`, malformed JSON, client-side timeout, a cross-origin redirect observed in manual-redirect mode, and the documented 404 error envelope. The redirect case proves that the client can observe the off-origin target; it does not claim that a complete production SSRF defense is implemented. Node and Python now consume the same versioned JSON conformance corpus at `docs/protocols/examples/v0.2/conformance-key-outcomes.json`. It covers valid, unknown, revoked, expired, unavailable and invalid outcomes, plus retired-key verification eligibility, revocation markers, invalid intervals and malformed timestamps. Both runners use the corpus's fixed UTC evaluation instant and report each fixture ID on mismatch. A second shared fixture, `conformance-proof-bindings.json`, supplies negative mutations for issuer, subject, publisher, revision, digest, extra and missing claims, unsafe `iat` and `revision`, unexpected protected-header members, unknown `kid` and unsupported algorithm. Both Node and Python execute every case against their binding validators and fail if any invalid mutation is accepted. These checks compare key-state outcome classification, not a complete end-to-end verifier result for every failure class. The Node and Python vector verifiers each exercise the same core identity-binding rejection set: wrong issuer, subject, publisher ID, revision (including unsafe integer), record digest, unknown kid, and unexpected protected-header member. Both also reject unexpected claims; Python additionally exercises a missing required publisher claim. These are local negative checks against the binding-validation functions, distinct from signature-tampering checks, which independently prove that altered signed payloads fail cryptographic verification.

Node, Python and Go execute the shared `conformance-encoding.json` corpus. Node and Python additionally execute `conformance-jcs.json` against their RFC 8785 libraries, including rejection of a JSON numeric token that overflows to a non-finite runtime value; Go is explicitly not treated as a general JCS implementation. It covers canonical unpadded Base64URL acceptance and rejection of padding, invalid alphabet, impossible lengths and non-canonical trailing bits; strict UTF-8 decoding; malformed JSON constants/trailing values; and duplicate JSON member names at root and nested levels, escaped-equivalent property names (`a` and `\\u0061`), unpaired high and low surrogate escapes, a valid surrogate pair, a valid non-ASCII combining-character string, and numeric overflow to a non-finite runtime value. A valid nested-object control case guards against false positives. The corpus is included in the multi-implementation report's fixture hashes.

A third verifier in Go uses the standard library's Ed25519 implementation to verify the published compact JWS, calculate the fixture record digest, and consume both shared conformance corpora. Its canonical JSON check is scoped to the published fixture's JSON data model (strings, objects and safe integers); it is not a general RFC 8785 implementation and must not be represented as one. This adds an independent cryptographic implementation and cross-check for the current vectors, while broader JCS edge-case coverage remains the responsibility of the dedicated RFC 8785 implementations and future conformance vectors.

This coverage statement describes code present in the repository; it is not a claim that the latest commit has passed CI. Record execution evidence below only after the corresponding workflow has completed successfully.

## Machine-readable conformance evidence

`docs/protocols/examples/v0.2/conformance-report.schema.json` defines a machine-readable execution-report format. Each result records the case ID, expected and actual outcome, status (`passed`, `failed` or `not_run`), and optional detail. Reports also identify the implementation/runtime, environment, dependency versions and SHA-256 digest of every fixture file.

`tools/fep-v0.2-vector/conformance-report.mjs` generates a fixture-hashed inventory for the shared key-outcome, proof-binding and encoding corpora, including their case IDs. Its entries are deliberately marked `not_run`: this inventory is not test execution evidence and must never be presented as a passing conformance report. CI publishes it as an artifact to make fixture identity and case inventory inspectable.

`tools/fep-v0.2-vector/conformance-runner.mjs` executes the Node published-vector verifier, Python published-vector verifier, Go verifier, bidirectional Node/Python participant exchange and localhost HTTP federation harness. It emits a report conforming to the report schema, including the SHA-256 of the eight source fixtures and one pass/fail result per execution suite. These are suite-level results, not per-test-case attestations; the verifier output is retained in `runner_output`. A report is generated only when CI actually executes the runner, and a failed suite makes the runner exit non-zero.

For every executed test, retain implementation name and version; fixture identifier and SHA-256 of fixture bytes; expected and actual outcome; test runner output and timestamp; environment and relevant dependency versions.

Do not store private keys in the repository or test artifacts. Deterministic test keys MUST be clearly marked as non-production.

## Independent interoperability procedure

1. Participant A publishes discovery, JWKS and one public signed record.
2. Participant B retrieves the record without shared code or private configuration.
3. B validates JSON, schema, JCS digest, JWS signature, key lifecycle and all claim bindings.
4. Repeat with A and B roles reversed.
5. Repeat using a second independent JOSE/JCS implementation.
6. Exchange negative fixtures and confirm identical rejection categories.

## Status reporting

A test is **planned** until it has execution evidence. A passing schema check alone does not establish cryptographic conformance, and one implementation's self-test does not establish interoperability.
