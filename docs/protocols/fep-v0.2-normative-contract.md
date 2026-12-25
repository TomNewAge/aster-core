# FEP 0.2 — Normative Interoperability Contract

**Protocol:** `aster-fep`  
**Profile:** `fep-record-jws-0.2`  
**Status:** Contract clarification proposal; subject to maintainer approval and independent security review  
**Compatibility:** FEP 0.1.1 remains unchanged

This document is normative for the FEP 0.2 profile. It resolves implementation choices that must not be left to individual implementations. If it conflicts with an earlier FEP 0.2 draft, this document is the proposed source of truth pending approval.

## 1. Conformance and version selection

1. An implementation MUST advertise FEP 0.2 only when it implements every mandatory requirement in this contract.
2. FEP 0.1.1 endpoints, response bodies, pagination behavior and error semantics MUST remain unchanged.
3. A client MUST select the version explicitly. It MUST NOT infer v0.2 from an unknown field or silently downgrade when the caller requires proof verification.
4. The FEP protocol version (`0.2`) and Humanity Record schema version (`0.1`) are independent.
5. The v0.2 profile is read-only. No write, update, delete, restricted-access or publisher-authentication endpoint is defined here.

## 2. Participant, publisher and record identity

The following identifiers have distinct meanings:

- **Participant ID:** the absolute HTTPS URI in the participant's discovery document at `participant.id`. It identifies the FEP origin operator's asserted participant identity.
- **Issuer (`iss`):** MUST exactly equal that participant ID.
- **Publisher ID:** the absolute URI in `record.publisher.id`. It identifies the publisher asserted by the record.
- **Subject (`sub`):** MUST exactly equal `record.id`.
- **Record key:** an origin-local path-safe retrieval key. It is not the record ID and is not an identity credential.

URI comparisons for these bindings are exact string comparisons after JSON parsing. Implementations MUST NOT lowercase, percent-decode, remove trailing slashes, resolve redirects or otherwise normalize identifiers before comparing them.

A participant MAY publish on behalf of multiple publishers. A valid proof demonstrates that the participant's signing key signed the asserted publisher relationship; it does not demonstrate that the publisher authorized the participant.

## 3. Record validation and canonicalization

Before computing a digest, a verifier MUST:

1. Parse the response as UTF-8 JSON.
2. Reject duplicate object member names at every nesting level.
3. Reject non-I-JSON input and values unsupported by RFC 8785, including invalid Unicode and non-finite numbers.
4. Validate the complete record against the declared Humanity Record schema and the applicable type-specific schema.
5. Require `schema_version`, `id`, `type`, `publisher.id`, and `revision` to be present and valid for proof binding.

All JSON numbers MUST be representable as finite IEEE 754 binary64 values. Parsers MUST reject numeric tokens that overflow to positive or negative infinity. Implementations MUST preserve RFC 8785 number semantics when canonicalizing; they MUST NOT apply implementation-specific decimal rounding before canonicalization. Integer-valued fields with protocol-defined integer semantics MUST be JSON integers in the safe-integer range `-(2^53 - 1)` through `2^53 - 1`. In particular, `revision` MUST be a positive safe integer and `iat` MUST be a safe integer. This safe-integer constraint applies to these semantic integer fields, not indiscriminately to all numeric-valued record properties.

The record digest is:

`BASE64URL_NOPAD(SHA-256(UTF8(JCS(record))))`

JCS means RFC 8785 JSON Canonicalization Scheme. The digest covers the complete record object, not the response envelope or proof object. Implementations MUST NOT omit, add, coerce or normalize record properties before hashing.

Base64url values MUST use the URL-safe alphabet and MUST omit padding. Decoders MUST reject invalid alphabet, impossible lengths and non-canonical encodings.

## 4. JWS proof profile

The proof is a JWS Compact Serialization with exactly three non-empty segments.

### 4.1 Protected header

The protected header MUST contain exactly these members:

- `alg`: `EdDSA`
- `kid`: the exact key identifier from the participant JWKS
- `typ`: `ASTER-FEP-RECORD-PROOF`

No unprotected header is permitted. `crit`, `b64`, `cty`, `jku`, `x5u` and embedded `jwk` headers are not supported and MUST be rejected. Unknown protected-header members MUST be rejected in this profile.

The protected-header JSON MUST be UTF-8 encoded after RFC 8785 canonicalization before base64url encoding.

### 4.2 Claims

The JWS payload MUST be a UTF-8 JSON object containing exactly:

- `iss`: participant ID
- `sub`: record ID
- `publisher_id`: record publisher ID
- `record_digest`: digest from section 3
- `revision`: record revision, positive safe JSON integer
- `iat`: signer-asserted Unix time in whole seconds, safe JSON integer
- `protocol`: `aster-fep`
- `protocol_version`: `0.2`

The claims JSON MUST be RFC 8785 canonicalized before base64url encoding. Unknown claims MUST be rejected by this profile. The JWS signing input is the exact ASCII bytes of:

`BASE64URL(JCS(protected-header)) + "." + BASE64URL(JCS(claims))`

Verifiers MUST verify the signature over the exact received compact-JWS signing input. They MUST NOT parse and reserialize the JWS before signature verification.

### 4.3 Binding checks

After cryptographic signature verification, the verifier MUST check all of the following:

- `iss` exactly equals the participant ID from the discovery document used to obtain the JWKS;
- `sub` exactly equals `record.id`;
- `publisher_id` exactly equals `record.publisher.id`;
- `revision` exactly equals `record.revision`;
- `record_digest` exactly equals the locally computed record digest;
- `protocol` and `protocol_version` have the exact values above;
- `kid` identifies the selected public key.

Any mismatch produces `invalid`.

## 5. Participant JWKS and key lifecycle

The JWKS endpoint is same-origin at `/.well-known/aster-fep-jwks.json`. A discovery document's `keys_endpoint`, when present, MUST resolve to this same HTTPS origin. Cross-origin key hosting is unsupported.

Each key MUST contain exactly the public members `kty`, `crv`, `use`, `alg`, `kid`, `x`, `fep_status`, `fep_not_before`, and `fep_not_after`, with `fep_revoked_at` present only when revoked:

- `kty=OKP`, `crv=Ed25519`, `use=sig`, `alg=EdDSA`;
- `kid` is unique within the participant's key history and MUST never be reused;
- `x` is the canonical unpadded base64url encoding of exactly 32 public-key bytes;
- timestamps are RFC 3339 UTC timestamps with the `Z` suffix;
- `fep_not_before` MUST be earlier than `fep_not_after`.

Private key members, including `d`, MUST never be published. Unknown JWK or FEP key members MUST be rejected by this profile.

Key states:

- **active:** may verify and may be used for new signatures while within its validity interval.
- **retired:** MUST NOT be used for new signatures; remains eligible for verification while within its declared validity interval. This does not provide trusted proof-of-signing-time or archival assurance.
- **revoked:** MUST NOT verify any proof. Revocation overrides the validity interval and all cache entries.

A key outside its validity interval produces `expired_key`. A key marked revoked produces `revoked_key`. A missing `kid` produces `unknown_key`. Key removal alone MUST NOT be interpreted as revocation.

The participant MUST publish a replacement key before using it. Planned rotation SHOULD overlap old and new keys. A participant MUST retain retired public keys for at least the maximum period in which it expects consumers to verify records signed by them, or explicitly document that older proofs may become unverifiable.

## 6. Key-set caching and freshness

A successful JWKS response MUST include `Cache-Control: public, max-age=N` where `0 <= N <= 300`. Consumers MUST NOT use a key set after its freshness lifetime without successful revalidation.

If revalidation fails after expiry, the result is `unavailable`. Consumers MUST NOT use stale keys to produce a `valid` result. A successfully revalidated response that marks a key revoked MUST immediately invalidate cached verification eligibility for that key. Once a consumer has successfully observed a key as revoked, it MUST treat that `(participant, kid)` as revoked for all subsequent verification decisions and MUST NOT restore eligibility from a later JWKS response that reports the key as active or retired. Consumers MUST retain this revocation tombstone for at least as long as they retain any verification state or proof that could refer to that key; persistent implementations MUST preserve it across restart.

This bounds compliant cache-based revocation visibility by the advertised freshness lifetime, at most five minutes; it does not promise instantaneous revocation across all intermediaries.

## 7. Verification outcomes

A verifier MUST expose one of these outcomes and MUST NOT collapse non-valid states into success:

- `valid`: signature, key state, issuer, bindings and digest all pass.
- `invalid`: malformed proof, unsupported or disallowed algorithm, signature failure, invalid claims, binding mismatch or digest mismatch.
- `unknown_key`: no key with the stated `kid` exists in the fresh JWKS for the stated participant.
- `revoked_key`: the selected key is explicitly revoked.
- `expired_key`: the selected key is outside its declared validity interval.
- `unsupported`: the verifier does not implement this proof profile or required protocol version.
- `unavailable`: discovery/JWKS retrieval or required revalidation is unavailable, or a safe verification decision cannot be made.

A record with any outcome other than `valid` MUST NOT be displayed as cryptographically verified. A user interface SHOULD show the outcome and avoid implying that a schema-valid or retrieved record is trusted.

## 8. API response contract

### 8.1 Discovery

The existing discovery document remains backward compatible. FEP 0.2 participants SHOULD advertise:

- `supported_protocol_versions` including `0.2`;
- `proof_profiles` including `fep-record-jws-0.2`;
- `keys_endpoint` with the same-origin JWKS URL.

These fields are additive. Existing v0.1.1 clients MUST be able to ignore them.

### 8.2 List

`GET /federation/v2/records` returns only public record references. Each item MUST contain `key`, `record_url`, `id`, `type`, `revision`, `updated_at` and `proof_profile`.

Unlisted records MUST NOT appear in listings. Restricted records MUST NOT be exposed by this unauthenticated profile. `next_cursor` MUST always be present and MUST be either an opaque string or JSON null. Pagination semantics and query binding follow the FEP 0.1.1 contract.

### 8.3 Retrieve

`GET /federation/v2/records/{record_key}` returns the envelope:

- `protocol = aster-fep`
- `protocol_version = 0.2`
- `record`: complete Humanity Record
- `proof.profile = fep-record-jws-0.2`
- `proof.jws`: compact JWS

A successful 200 response MUST contain a proof. A server MUST NOT omit an unavailable proof and return the record as if verified.

### 8.4 Conditional requests

The ETag MUST change whenever the record bytes under the FEP representation or the proof changes. A 304 response MUST only be returned when the selected representation, including its proof, is unchanged. Last-Modified MUST reflect the latest change to either the record or proof. ETags are cache validators, not signatures.

### 8.5 Error envelope

All non-2xx JSON errors MUST use:

```json
{
  "error": {
    "code": "record_not_found",
    "message": "The requested record was not found.",
    "request_id": "opaque-request-id"
  }
}
```

Required mappings:

| HTTP | Error code | Meaning |
|---|---|---|
| 400 | `invalid_request` | Invalid key, query or cursor |
| 404 | `record_not_found` | Missing record or not retrievable under visibility rules |
| 406 | `not_acceptable` | Unsupported representation |
| 410 | `record_gone` | Record permanently removed |
| 413 | `response_too_large` | Response exceeds documented limit |
| 429 | `rate_limited` | Rate limit exceeded |
| 500 | `internal_error` | Unexpected server failure |
| 503 | `temporarily_unavailable` | Service temporarily unavailable |

Servers SHOULD include `Retry-After` on 429 and 503. Error messages MUST NOT disclose restricted content, secrets or internal stack traces.

## 9. Security and privacy boundaries

FEP 0.2 proofs establish cryptographic integrity and a participant-origin assertion only. They do not prove legal identity, publisher authorization, truth, consent, safeguarding suitability, endorsement or general trustworthiness.

Consumers MUST use a maintained JOSE implementation with an explicit EdDSA/Ed25519 allowlist. They MUST reject `none`, algorithm/key-type mismatches, malformed compact serialization and unsupported headers. Implementations MUST NOT implement cryptographic primitives themselves.

Consumers MUST protect outbound discovery and JWKS retrieval against SSRF, unsafe redirects, DNS rebinding and private-network destinations. Record links are untrusted data and MUST NOT be fetched automatically.

Public federation MUST NOT contain children's personal data, direct contact details, precise locations, identifiable images, consent records or safeguarding information. Unlisted is not confidential. Restricted records remain unsupported.

## 10. Conformance gates

A release candidate MUST pass:

1. JSON Schema validation for record, JWKS and proof envelope.
2. OpenAPI 3.1 parsing and complete reference resolution.
3. Published deterministic JCS/SHA-256/Ed25519 vector.
4. Positive proof verification in at least two independent implementations.
5. Negative tests for tampering, wrong key, malformed JWS, duplicate JSON members, invalid base64url, wrong issuer, publisher, subject, revision and digest.
6. Key lifecycle tests for active, retired, revoked, expired, unknown and stale/unavailable JWKS.
7. Visibility tests for public, unlisted and restricted records.
8. v0.1.1 compatibility tests.
9. Independent two-participant testing before claiming federation interoperability.

Passing these gates does not establish legal identity or production security. An independent security review and deployment-specific threat assessment remain required.

## 11. Explicit non-goals

This contract does not define publisher write APIs, restricted-record authorization, global identity, trust scoring, payment, automated matching decisions, end-to-end encryption, trusted timestamps, non-repudiation, Kids & Sparks Hub integration or production deployment.
