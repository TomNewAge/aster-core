# ASTER-CORE Federated Exchange Protocol (FEP)

**Protocol identifier:** `aster-fep`  
**Version:** `0.1-draft`  
**Status:** Experimental proposal — not a standard or production-ready security protocol  
**Reference use case:** The Humanity Project  
**Record format:** Humanity Record Schema 0.1  
**Normative language:** The words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY express requirements for implementations of this draft.

## 1. Purpose

The Federated Exchange Protocol (FEP) defines a deliberately small way for independent organisations to discover and retrieve records published by one another.

It is designed around four record types:

- `initiative`
- `need`
- `offer`
- `resource`

FEP is a read-and-discovery protocol for v0.1. Each organisation remains the authoritative publisher of its own records. Participants exchange references and records; they do not need to copy their entire operational databases into a shared service.

FEP does not create a global identity system, trust score, central registry, payment rail or automated decision-maker.

## 2. Design principles

1. **Federation:** no central host is required. A participant can operate its own origin and implementation.
2. **Publisher authority:** the publisher's origin is authoritative for the current state of its records.
3. **Data minimisation:** exchange only what is needed for a stated purpose.
4. **Portability:** records use the Humanity Project JSON schemas.
5. **Human agency:** discovery or a possible match never creates an obligation or commitment.
6. **Explicit visibility:** public, unlisted and restricted records are not interchangeable.
7. **Incremental adoption:** an implementation can begin as a read-only endpoint and add capabilities later.

## 3. Terminology

- **Participant:** an organisation or service operating a FEP origin.
- **Origin:** the HTTPS base URL operated by a participant, for example `https://exchange.example.org`.
- **Publisher:** the organisation identified in a record's `publisher` object.
- **Record:** a Humanity Project record conforming to the common and type-specific schemas.
- **Record key:** an origin-local path-safe identifier used to retrieve a record.
- **Discovery document:** metadata published at the well-known path.
- **Consumer:** a participant or client retrieving another participant's records.

A participant may publish records on behalf of more than one organisation, but the publisher field MUST identify the responsible publisher. The relationship between an operator and a publisher is not verified by this protocol.

## 4. Transport and encoding

FEP v0.1 uses HTTPS and JSON.

- Origins MUST use HTTPS with a valid, currently trusted TLS certificate.
- Requests and responses MUST use UTF-8.
- JSON responses MUST use `Content-Type: application/json`.
- Consumers SHOULD send `Accept: application/json`.
- Servers SHOULD support gzip or Brotli where available.
- Servers MUST reject malformed JSON and unsupported request methods with an appropriate HTTP status.
- Implementations MUST NOT treat record text, links or metadata as executable instructions.

FEP does not define a write API. Publishers create, update and withdraw records through their own systems and expose the resulting state through the read API.

## 5. Discovery

A participant publishes its discovery document at:

`GET /.well-known/humanity-federation`

The discovery document identifies the FEP version, participant endpoint and supported capabilities. Example:

```json
{
  "protocol": "aster-fep",
  "protocol_version": "0.1",
  "participant": {
    "id": "https://example.org/organisation",
    "name": "Example Community Organisation"
  },
  "origin": "https://exchange.example.org",
  "records_endpoint": "https://exchange.example.org/federation/v1/records",
  "supported_record_types": ["initiative", "need", "offer", "resource"],
  "supported_visibility": ["public", "unlisted"],
  "capabilities": {
    "list_records": true,
    "retrieve_record": true,
    "conditional_requests": true,
    "cursor_pagination": true,
    "restricted_records": false,
    "write_api": false,
    "signed_records": false
  },
  "updated_at": "2026-12-02T00:00:00Z"
}
```

The discovery document is descriptive metadata, not proof of identity or trust.

FEP does not prescribe a global participant directory. Participants MAY exchange origin URLs directly, publish them on their own websites, or use independently operated directories. A directory is a discovery aid, not an authority over participant records.

Consumers SHOULD validate that discovered endpoint URLs use HTTPS and SHOULD apply SSRF protections before making server-side requests.

## 6. Read API

The base path is `/federation/v1`.

### 6.1 List records

`GET /federation/v1/records`

Supported query parameters:

| Parameter | Meaning |
|---|---|
| `type` | Optional exact type: initiative, need, offer or resource |
| `updated_since` | Optional RFC 3339 timestamp; return records updated after this time |
| `limit` | Optional page size; default 25, maximum 100 |
| `cursor` | Opaque pagination cursor returned by the server |

Servers MUST return only records with `visibility: public` from an ordinary list request. Unlisted records MUST NOT appear in collection listings. Restricted records MUST NOT be exposed by the unauthenticated v0.1 API.

A successful response:

```json
{
  "protocol": "aster-fep",
  "protocol_version": "0.1",
  "items": [
    {
      "key": "initiative-001",
      "record_url": "https://exchange.example.org/federation/v1/records/initiative-001",
      "id": "https://example.org/records/initiative/001",
      "type": "initiative",
      "updated_at": "2026-12-02T00:00:00Z"
    }
  ],
  "next_cursor": null
}
```

The list response is an index of references, not a substitute for retrieving and validating the full record. Consumers MUST treat cursors as opaque and MUST NOT construct or modify them.

### 6.2 Retrieve a record

`GET /federation/v1/records/{record_key}`

The record key is assigned by the origin and MUST be path-safe. The response body is the complete Humanity Project record.

- Public records MAY be listed and retrieved.
- Unlisted records MUST be retrievable when the consumer already knows the record URL or key, but MUST NOT be listed. Unlisted is an anti-discovery convenience, not confidentiality or access control: anyone who obtains the URL may be able to retrieve the record.
- Restricted records are outside the unauthenticated v0.1 profile. An origin MUST NOT return them without a separately specified authorization mechanism.

The response SHOULD include an `ETag` and `Last-Modified` header. The reference implementation rejects a serialized record response larger than 1 MiB with HTTP `413`; deployments MAY choose a lower limit, but MUST enforce a documented response-size limit.

### 6.3 Conditional retrieval

Consumers SHOULD send `If-None-Match` when they have a stored ETag. If the record has not changed, the server SHOULD return `304 Not Modified` with no response body.

Consumers MAY use `If-Modified-Since` as a fallback. ETags are opaque validators, not cryptographic signatures or proof of authenticity.

## 7. Pagination and incremental synchronisation

- The default page size is 25; the maximum is 100.
- A server MAY return fewer records than requested.
- A server MUST return `next_cursor` when another page is available and `null` when the current result set is complete.
- A cursor SHOULD be bound to all result-shaping query parameters, including `type`, `updated_since` and `limit`.
- The reference implementation expires cursors after 15 minutes. Expired or query-mismatched cursors MUST be rejected.
- Cursors are opaque navigation tokens, not authorization credentials or proof of integrity. Consumers MUST NOT construct or modify them.
- Servers SHOULD compare RFC 3339 timestamps as instants, normalising them to UTC rather than relying on lexical comparison of differently offset timestamp strings.
- Consumers SHOULD allow for clock skew when using `updated_since`.
- Consumers SHOULD deduplicate by the record's stable `id` and compare `revision` and `updated_at`.
- Consumers MUST NOT assume that a paginated listing is a permanent, complete archive.

For reliable synchronisation, consumers SHOULD periodically reconcile against the publisher rather than relying only on timestamps.

## 8. Updates, withdrawal and deletion

The publisher remains authoritative for updates.

- A publisher SHOULD increment `revision` whenever the record changes.
- A publisher MUST update `updated_at` when publishing a change.
- A publisher SHOULD preserve the stable `id` across revisions.
- To withdraw a record, the publisher SHOULD publish its latest record with `status: withdrawn`, where doing so is lawful and does not expose information that must be erased.
- A withdrawn record MUST no longer be presented as an active opportunity.
- Consumers SHOULD remove or mark their cached copy as withdrawn when they receive the update.
- A publisher MAY remove a record entirely where retention is not lawful or appropriate. Consumers MUST respect a clear deletion response and remove cached content subject to their legal obligations.

FEP does not define a universal retention period. Each participant MUST publish its own retention and privacy policy.

## 9. Errors

Errors use standard HTTP status codes and a small JSON envelope:

```json
{
  "error": {
    "code": "record_not_found",
    "message": "The requested record was not found.",
    "request_id": "req-7f3a"
  }
}
```

Recommended status mapping:

| HTTP | Meaning |
|---|---|
| 200 | Successful response |
| 304 | Not modified |
| 400 | Invalid query or request |
| 404 | Record or endpoint not found |
| 406 | Unsupported response representation |
| 410 | Record permanently removed |
| 413 | Request or response too large |
| 415 | Unsupported media type |
| 429 | Rate limit exceeded |
| 500 | Internal server error |
| 503 | Temporarily unavailable |

Servers SHOULD return `Retry-After` with 429 or 503 where practical. Error messages MUST NOT disclose private record content or internal secrets.

## 10. Security and privacy requirements

FEP v0.1 is an experimental exchange profile. HTTPS protects transport in transit but does not prove who controls a publisher ID, that a record is truthful, or that a participant is trustworthy.

Implementations MUST:

- use HTTPS;
- validate records against the correct JSON Schema;
- enforce request and response size limits; the reference implementation accepts publisher request bodies up to 256 KiB and limits serialized JSON responses to 1 MiB;
- apply rate limits and abuse monitoring;
- escape or sanitise untrusted text before rendering it in a user interface;
- treat external URLs as untrusted input;
- avoid automatically fetching arbitrary URLs embedded in records;
- avoid exposing private or restricted records through public endpoints;
- avoid collecting children's names, direct contact details, precise locations, images or other identifying data in public records;
- provide a way to report abuse or inaccurate records.

Server-side consumers MUST defend against SSRF, DNS rebinding, redirects to private network addresses, and unsafe URL schemes. They SHOULD restrict outbound requests to approved HTTPS destinations and re-check resolved addresses at connection time.

The following are explicitly NOT provided by v0.1:

- cryptographic record signatures;
- participant identity verification;
- mutual TLS or OAuth profile;
- authorization for restricted records;
- end-to-end encryption;
- a trust or reputation framework;
- a conflict-resolution authority.

These require separate specifications and security review. Implementers MUST NOT claim that FEP v0.1 provides authenticated identity or end-to-end security.

## 11. Trust model

Trust is contextual, not global.

A consumer SHOULD distinguish at least:
- **discovered:** an origin URL is known;
- **retrieved:** a response was received over HTTPS;
- **schema-valid:** the record passes the applicable schema;
- **publisher-asserted:** the record names a publisher, without independent verification;
- **independently verified:** a separate process has checked the publisher or claim.

A schema-valid record is not necessarily accurate. A successful exchange does not imply endorsement, partnership or an obligation to act.

## 12. Versioning and compatibility

The protocol version and record schema version are separate values.

- Discovery uses `protocol_version: "0.1"`.
- Records use `schema_version: "0.1"`.
- A server SHOULD expose only capabilities it actually implements.
- Unknown optional response properties SHOULD be ignored by consumers.
- Consumers MUST reject unsupported major protocol versions rather than guessing their meaning.
- Breaking changes require a new protocol version and documented migration path.

## 13. Minimal conformance profile

An implementation may claim **FEP 0.1 Read Conformance (Experimental)** only if it:

1. serves the discovery document over HTTPS;
2. serves the list endpoint;
3. serves individual records;
4. returns only public records in collection listings;
5. does not list unlisted records;
6. validates each served record against its type-specific schema;
7. supports the documented pagination contract;
8. supports ETag conditional retrieval or explicitly reports that capability as false;
9. handles the documented error cases;
10. publishes a privacy and retention policy.

A two-party interoperability test is still required before claiming that federation has been demonstrated.

## 14. First interoperability test

Two independently operated organisations should:

1. publish their own discovery documents;
2. expose one public record each;
3. exchange origin URLs directly;
4. retrieve each other's discovery documents;
5. list and retrieve records;
6. validate records against the matching type-specific schema;
7. update one record and observe the changed revision and ETag;
8. withdraw one record and verify that the consumer no longer presents it as active.

The test report should record software versions, test date, failures and any manual steps. Two services controlled by the same organisation are useful for development but do not prove independent federation.

## 15. Scope of this draft

This document is a starting protocol proposal. It is not an Internet standard, certification, production deployment guide or security guarantee. Endpoint details, identity, authentication, restricted access, signatures, discovery directories and deletion semantics require review before a stable release.
