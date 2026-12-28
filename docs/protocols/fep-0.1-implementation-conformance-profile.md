# FEP 0.1 — Independent Implementation Conformance Profile

**Status:** Experimental test profile  
**Protocol baseline:** ASTER-CORE Federated Exchange Protocol 0.1-draft  
**Purpose:** Define the observable compatibility contract that two independently implemented FEP participants must satisfy to demonstrate interoperability.

This document clarifies how to test the existing FEP 0.1 draft. It does not silently change the protocol, add capabilities, or claim production readiness. If a requirement here conflicts with the protocol specification, the specification takes precedence and the discrepancy must be recorded for review.

## 1. What interoperability means

Two implementations interoperate when each can independently:

1. publish a discovery document describing its own origin and read capabilities;
2. discover the other's advertised read endpoint;
3. list and retrieve the other's public records;
4. retrieve an unlisted record only when its key is already known;
5. validate retrieved records using the agreed Humanity Record Schema version;
6. process pagination and conditional retrieval without implementation-specific assumptions;
7. observe an update and a withdrawal from the publisher; and
8. handle invalid requests and unsafe embedded URLs without exposing restricted data or performing unsafe fetches.

The implementations MUST use separate origins and separate data stores. No shared database, shared application code, shared administrative credentials, or direct database access may be used for the exchange test. Test orchestration may coordinate the test but must not act as a data broker.

A successful test demonstrates compatibility for the tested profile only. It does not establish identity, truthfulness, trust, legal compliance, resilience, or production security.

## 2. Version and representation contract

| Element | Required contract |
|---|---|
| Protocol identifier | `aster-fep` |
| Protocol version | `0.1` in discovery and protocol response envelopes |
| Record schema version | `0.1`, validated independently of the protocol version |
| Transport | HTTPS |
| Encoding | UTF-8 JSON |
| JSON media type | `application/json` |
| Record types | `initiative`, `need`, `offer`, `resource` |
| List endpoint | `GET /federation/v1/records` |
| Retrieve endpoint | `GET /federation/v1/records/{record_key}` |
| Discovery endpoint | `GET /.well-known/humanity-federation` |

Consumers MUST NOT infer support for a capability that the discovery document reports as false or omits. Unknown optional JSON properties SHOULD be ignored. Unsupported major protocol versions MUST be rejected rather than interpreted speculatively.

## 3. Discovery contract

Each participant MUST serve a discovery document at the well-known path. At minimum, the document must provide:

- `protocol` and `protocol_version`;
- participant metadata;
- `origin`;
- an absolute HTTPS `records_endpoint`;
- `supported_record_types`;
- `supported_visibility`;
- a `capabilities` object that truthfully describes list, retrieve, conditional request, cursor pagination, restricted-record and write-API support; and
- `updated_at`.

The consumer MUST validate that the advertised origin and records endpoint use HTTPS and that the endpoint belongs to the advertised origin. The consumer MUST NOT follow a discovery endpoint to an unrelated origin without an explicit, separately reviewed policy.

Discovery is metadata, not authentication. A successful discovery response does not prove that the operator controls the publisher identity named in a record.

## 4. Listing and retrieval contract

### 4.1 Listing

A list request MAY use `type`, `updated_since`, `limit` and `cursor`.

- Default limit: 25.
- Maximum limit: 100.
- The server MUST list public records only.
- Unlisted records MUST NOT appear in a collection response.
- Restricted records MUST NOT be disclosed by the unauthenticated v0.1 profile.
- Each item MUST provide a record key, absolute record URL, stable record ID, type and update timestamp.
- The consumer MUST treat `next_cursor` as opaque and pass it back unchanged.
- The consumer MUST NOT assume that pages form a permanent archive.

### 4.2 Retrieval

A consumer retrieves a record using the record key and validates the complete response against the matching schema.

- A public record MAY be listed and retrieved.
- An unlisted record MUST be retrievable when the key is already known, but MUST remain absent from listings.
- An unknown key returns 404 using the documented error envelope.
- A restricted record MUST NOT be returned without a separately specified authorization mechanism.
- The consumer MUST NOT treat a successful HTTP response as proof that record claims are true.

### 4.3 Origin and URL safety

A consumer that performs server-side requests MUST defend against SSRF, DNS rebinding, redirects to private or link-local addresses, and unsafe URL schemes. It MUST re-check resolved addresses at connection time and MUST NOT automatically fetch arbitrary URLs embedded in record content.

The interoperability test MUST include a malicious record containing an unsafe URL and verify that the consumer does not fetch it.

## 5. Update, withdrawal and cache contract

The publisher remains authoritative.

For a record update, the publisher SHOULD preserve the stable `id`, increment `revision`, update `updated_at`, and return a changed representation and validator. A consumer MUST compare stable IDs and MUST NOT treat a stale cached revision as newer than the publisher's current representation.

For a withdrawal, the publisher SHOULD expose the withdrawn state where lawful and appropriate. A consumer MUST stop presenting a withdrawn record as an active opportunity after observing the withdrawal. If the publisher permanently removes a record, the consumer MUST respect a clear deletion response and remove cached content subject to its legal obligations.

ETags are cache validators, not signatures or identity proofs. A matching `If-None-Match` may produce 304 with no response body.

## 6. Error handling contract

Implementations MUST use HTTP status codes consistently with the FEP 0.1 draft and MUST NOT include private record content, secrets or internal stack traces in error messages.

At minimum, the test suite covers:

| Condition | Expected result |
|---|---|
| Unknown record key | 404 |
| Malformed query | 400 |
| Unsupported media type | 415 |
| Oversized request or response | 413 |
| Conditional request with unchanged representation | 304 |
| Excessive request rate | 429 or documented equivalent protection |
| Temporary service failure | 503 where applicable |

Error responses SHOULD use the FEP JSON error envelope and SHOULD include a request identifier.

## 7. Independent implementation test matrix

Each test is run in both directions: A consumes B, then B consumes A, except where a test is explicitly publisher-specific.

| ID | Test | Pass condition |
|---|---|---|
| IC-01 | Discovery | Both clients parse the other's discovery document and version |
| IC-02 | Endpoint validation | Both clients accept the advertised same-origin HTTPS endpoint and reject a deliberately mismatched endpoint |
| IC-03 | Public listing | Each client lists the other's public synthetic record |
| IC-04 | Schema validation | Each client validates the retrieved record with the agreed schema |
| IC-05 | Unlisted visibility | Known unlisted record is retrievable but absent from listings |
| IC-06 | Restricted visibility | No restricted record content is exposed unauthenticated |
| IC-07 | Pagination | Client follows an opaque cursor unchanged and reaches the next page |
| IC-08 | Conditional retrieval | Client sends ETag; unchanged record yields 304 and no body |
| IC-09 | Update | Client observes changed revision, updated_at and representation/ETag |
| IC-10 | Withdrawal | Client no longer presents the withdrawn record as active |
| IC-11 | Invalid input | Malformed query is rejected with documented status and safe error |
| IC-12 | Rate protection | Excessive requests are throttled or rejected as documented |
| IC-13 | Unsafe embedded URL | Consumer does not automatically fetch the URL |
| IC-14 | Size limits | Oversized request/response is rejected at the documented boundary |
| IC-15 | Unknown optional property | Consumer ignores an unknown optional property without failing validation of known required fields |
| IC-16 | Unsupported major version | Consumer rejects rather than guesses |

Tests that depend on deployment controls not implemented by the reference server MUST be marked **Not implemented / not tested**, not passed by assumption.

## 8. Test evidence and result recording

The report MUST record:

- operator and implementation name for Participant A and Participant B;
- repository URL and exact commit or release identifier for each implementation;
- runtime and dependency versions;
- origin URLs (test-only);
- schema version and synthetic fixture identifiers;
- date and environment;
- result for every test: Pass, Fail, Not implemented, or Not applicable;
- request/response evidence with secrets and personal data removed;
- manual setup steps and deviations; and
- issues discovered and their disposition.

Do not use real children's data, direct contact details, precise locations, images, consent records or safeguarding information in interoperability fixtures.

## 9. Minimum demonstration threshold

The demonstration may be described as **FEP 0.1 interoperability demonstrated between the named implementations** only when:

1. two independently operated origins and data stores are used;
2. both implementations successfully consume the other's discovery, list and retrieve endpoints;
3. update and withdrawal are observed in both directions;
4. all applicable core tests pass;
5. security-sensitive tests are either passed or clearly reported as not implemented, with no unsafe behavior concealed; and
6. the complete evidence report is published.

Do not claim universal FEP compatibility from a two-implementation test. Do not claim production readiness from this demonstration.

## 10. Recommended execution sequence

1. Freeze the exact FEP 0.1 and Humanity Record Schema 0.1 inputs used by the test.
2. Run the existing Python reference implementation as Participant A.
3. Build a minimal independent TypeScript implementation as Participant B, using the published contract rather than copying Python implementation code.
4. Run the matrix in both directions using synthetic fixtures.
5. Publish the evidence report and record incompatibilities as issues.
6. Only then decide whether a third implementation (for example Go) adds useful coverage.

This test profile is intentionally implementation-neutral. The Python reference implementation is one participant, not the definition of the protocol.
