# ASTER-CORE Federated Exchange Protocol 0.2 — Draft Proposal

**Protocol identifier:** `aster-fep`  
**Version:** `0.2-draft`  
**Status:** Design proposal — experimental; not a standard or production-ready security protocol  
**Compatibility baseline:** FEP 0.1.1  
**Record schema baseline:** Humanity Record Schema 0.1 remains valid  
**Primary change:** Optional cryptographic provenance for records, with explicit key discovery and lifecycle  
**Normative language:** The words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY express requirements of this draft.

## 1. Purpose

FEP 0.2 proposes an opt-in verification profile for participants that need to check whether a record was signed by a key published by the record's claimed participant origin and whether the signed record content has changed.

FEP 0.2 builds on the read-and-discovery model of FEP 0.1.1. It does not replace publisher authority, create a central identity provider, or make a signature equivalent to legal identity, truth, consent, safety, or trust.

The design keeps protocol semantics vendor-neutral and separates:
- participant origin and publisher claims;
- cryptographic key control;
- record integrity and provenance;
- independent organisational identity checks;
- human decisions and commitments.

## 2. Compatibility and versioning

1. FEP 0.1.1 remains supported without modification.
2. FEP 0.2 is an optional protocol profile served under `/federation/v2`.
3. The existing `/.well-known/humanity-federation` discovery document MAY advertise both supported versions and a key-set URL.
4. A consumer MUST NOT silently interpret a v0.1 response as a v0.2 signed response.
5. The Humanity Record schema version remains separate from the FEP protocol version. A v0.2 response MAY carry a record conforming to Humanity Record Schema 0.1.
6. The v0.1.1 endpoints and payload shapes remain unchanged.

## 3. Scope of the first v0.2 profile

The initial v0.2 profile covers:
- participant key publication and discovery;
- signed record proofs;
- record-integrity verification;
- key rotation and revocation metadata;
- explicit verification outcomes and failure handling;
- interoperability test vectors.

The initial profile remains read-only. It does not standardise a network write API, restricted-record access, participant directory, trust score, automated matching, payments, or cross-participant workflow execution.

## 4. Cryptographic profile

### 4.1 Algorithms

The draft selects:
- Ed25519 signatures;
- JWS Compact Serialization;
- JOSE `EdDSA` algorithm identifier;
- JSON Canonicalization Scheme (JCS, RFC 8785) for hashing the record JSON;
- SHA-256 for the record digest;
- base64url encoding as defined by JOSE.

Implementations MUST use a maintained JOSE and Ed25519 implementation. They MUST NOT implement cryptographic primitives themselves. Consumers MUST use an explicit algorithm allowlist and MUST reject `none`, unknown algorithms, key-type mismatches, malformed tokens, and unsupported critical headers.

This is a proposed profile. The exact interoperability fixtures and library behavior must be reviewed before implementation is considered stable.

### 4.2 Record digest

Before verification, the consumer MUST validate the record against its declared Humanity Record schema version and type-specific schema.

The consumer then canonicalizes the complete record JSON using RFC 8785 and computes:

`record_digest = BASE64URL(SHA-256(JCS(record)))`

The digest covers all record properties, including the stable record ID, publisher, revision, status, visibility, timestamps and details. The consumer MUST reject duplicate JSON object member names before canonicalization. Inputs MUST satisfy the I-JSON constraints required by RFC 8785; implementations MUST NOT silently normalize Unicode strings or coerce unsupported numeric values.

### 4.3 Signed proof claims

The proof is a JWS Compact Serialization whose protected header MUST contain:
- `alg: "EdDSA"`;
- `kid`: the key identifier published by the participant;
- `typ: "ASTER-FEP-RECORD-PROOF"`.

The signed claims MUST contain:
- `iss`: the participant identifier from the participant's own FEP discovery document;
- `sub`: the record's stable `id`;
- `publisher_id`: the exact value of `record.publisher.id`;
- `record_digest`: the digest defined above;
- `revision`: the record revision;
- `iat`: proof creation time in Unix seconds;
- `protocol`: `aster-fep`;
- `protocol_version`: `0.2`.

The JWS protected-header JSON and claims JSON MUST each be serialized as UTF-8 RFC 8785 JCS before base64url encoding. Duplicate JSON member names MUST be rejected in both. This makes the proof representation deterministic across conforming signers; verifiers still validate the JWS over the exact received compact-serialization bytes.

The issuer MUST ensure `iss` equals its own advertised discovery `participant.id`; `publisher_id` equals `record.publisher.id`; `sub` equals `record.id`; and `revision` equals `record.revision`. Consumers MUST independently verify all four relationships and the digest. A valid signature over mismatched claims MUST fail verification.

This distinction is intentional: one participant may publish records on behalf of more than one publisher. The signature proves that the participant controlling the key signed the record and asserted the publisher relationship. It does NOT prove that the publisher authorised the participant or that the publisher controls the signing key.

The JWS is carried in a separate `proof.jws` property alongside the record in the response envelope. The JWS payload contains the record digest and binding claims, not the record body.

### 4.4 Verification result

A consumer MUST distinguish at least these outcomes:
- `valid`: cryptographic signature, key status, participant issuer, publisher binding, subject, revision and digest all verify;
- `invalid`: a signature, claim, digest, algorithm or key relationship fails;
- `unknown_key`: the key identifier is not published by the participant identified in `iss`;
- `revoked_key`: the key is marked revoked under the applicable revocation policy;
- `expired_key`: the key is outside its declared validity interval;
- `unsupported`: the consumer does not support the advertised proof profile;
- `unavailable`: the key-set or verification dependency cannot be reached or is too stale to use safely.

A consumer MUST NOT convert `unknown_key`, `unavailable`, or `unsupported` into `valid`. User interfaces MUST NOT display an unverified record as verified.

## 5. Participant key discovery

A participant publishes a JWKS-compatible document at:

`GET /.well-known/aster-fep-jwks.json`

The discovery document SHOULD advertise this endpoint and the supported proof profile. The key set belongs to the participant origin identified by the discovery document; it is not resolved from the record's publisher URL.

Each published signing key MUST include the standard public JWK members:
- `kty: "OKP"`;
- `crv: "Ed25519"`;
- `use: "sig"`;
- `alg: "EdDSA"`;
- `kid`: a stable, unique, never-reused identifier within that participant's key history;
- `x`: the base64url-encoded 32-byte public key.

The FEP profile additionally defines these key metadata members:
- `fep_status`: `active`, `retired`, or `revoked`;
- `fep_not_before` and `fep_not_after`: validity timestamps;
- `fep_revoked_at`: required when `fep_status` is `revoked`.

These FEP-specific members are protocol extensions, not standard JWK members. Private key material, including JWK `d`, MUST never appear in a public key set. Consumers MUST reject a public key object containing private key material.

A key set is public metadata, not proof that the named organisation is legally registered or trustworthy. HTTPS origin control establishes the initial source of the key set; it does not independently verify the organisation behind the origin.

### 5.1 Key-set caching and revocation visibility

A participant's key-set response MUST provide explicit HTTP cache directives with a maximum freshness lifetime of 300 seconds. Consumers MUST NOT use a cached key set beyond its freshness lifetime without successful revalidation.

If revalidation fails after the cached key set expires, verification MUST return `unavailable`; the consumer MUST NOT treat a formerly active key as currently valid.

This profile therefore bounds ordinary cache-based revocation visibility to five minutes for compliant consumers. It does not promise instantaneous global revocation. Deployments SHOULD publish revocation changes immediately and purge their own intermediary caches.

## 6. Key lifecycle

### 6.1 Key states and verification rules

The key state controls whether a key may create new proofs and whether a consumer may accept an existing proof:

| State | New signatures | Verification of existing proofs |
|---|---|---|
| `active` | MAY sign within the declared validity interval | MAY verify within the declared validity interval |
| `retired` | MUST NOT sign new proofs | MAY verify historical proofs within the declared validity interval, provided the key is not revoked and the key-set state is fresh |
| `revoked` | MUST NOT sign | MUST return `revoked_key`; fail closed regardless of the proof's `iat` |

A retired key is retained for historical verification, not continued signing. Retirement is not revocation. A verifier MUST NOT infer that a proof was created before retirement merely because its signed `iat` claims an earlier time: `iat` is signer-asserted and is not independently trusted.

A key outside `fep_not_before` or `fep_not_after` MUST return `expired_key`. The validity interval is inclusive at `fep_not_before` and exclusive at `fep_not_after`. Implementations MUST use a consistent UTC time source and MUST NOT silently extend validity because a key is cached.

### 6.2 Publication and rotation

- A participant SHOULD publish a replacement public key before using it.
- During planned rotation, old and new public keys SHOULD overlap for a documented transition period.
- A new proof MUST use a key whose state is `active` and whose current time is within its validity interval.
- A key MUST NOT be reused across unrelated participant identities.
- A `kid` MUST be unique within the participant's published key set and MUST never be reassigned to different key material, including after a key has been removed.
- A compromised key MUST be marked `revoked` as soon as practicable, with `fep_revoked_at` recording the publication owner's declared revocation time.
- Key removal MUST NOT be treated as equivalent to revocation. Participants SHOULD retain revoked-key metadata so consumers can distinguish revocation from an unknown key.

### 6.3 Cache and failure behavior

A consumer MAY use a cached key set only while it remains within the advertised HTTP freshness lifetime, which MUST NOT exceed 300 seconds. A consumer MUST successfully revalidate before using a stale key set.

If revalidation fails after freshness expires, verification MUST return `unavailable`. If a fresh key set does not contain the requested `kid`, verification MUST return `unknown_key`. If the key is present and marked revoked, verification MUST return `revoked_key`. If it is present but outside its validity interval, verification MUST return `expired_key`.

A consumer MUST NOT treat an unavailable key set, removed key, retired key or unrecognised key state as `valid`. An unrecognised state MUST fail closed and be reported as `unsupported` or `invalid`, according to the implementation's documented error mapping.

The v0.2 draft does not claim non-repudiation or reliable proof of when a signature was created. Historical verification of retired keys proves only that the signature matches the retained public key and signed content under the current verification policy; it does not prove when the signature was made.

## 7. v0.2 read API

### 7.1 Discovery

The existing well-known discovery document MAY add:
- `supported_protocol_versions`;
- `proof_profiles`;
- `keys_endpoint`.

These fields are additive. Existing v0.1 consumers MUST ignore unknown optional properties. The `keys_endpoint` MUST resolve to the advertised participant origin; cross-origin key hosting is outside this initial profile.

### 7.2 List records

`GET /federation/v2/records`

The v2 listing retains the v0.1.1 public-only listing rules and pagination contract. Each item MUST identify the record URL, stable ID, type, revision, update time, and advertised proof profile. Listing metadata itself is not a signed record proof.

### 7.3 Retrieve record

`GET /federation/v2/records/{record_key}`

A successful response uses an envelope:

```json
{
  "protocol": "aster-fep",
  "protocol_version": "0.2",
  "record": {
    "schema_version": "0.1",
    "id": "https://example.org/records/initiative/001",
    "type": "initiative",
    "publisher": {
      "id": "https://example.org/organisation",
      "name": "Example Organisation"
    },
    "title": "Example initiative",
    "summary": "A synthetic example record.",
    "language": "en",
    "status": "active",
    "visibility": "public",
    "created_at": "2026-12-01T00:00:00Z",
    "updated_at": "2026-12-02T00:00:00Z",
    "revision": 1
  },
  "proof": {
    "profile": "fep-record-jws-0.2",
    "jws": "<compact-JWS>"
  }
}
```

The example record is illustrative and synthetic. Production schemas remain authoritative for required properties.

The v2 endpoint MUST preserve the v0.1.1 visibility boundary:
- only public records appear in collection listings;
- unlisted records MAY be retrieved by known key but MUST NOT be listed;
- restricted records MUST NOT be exposed by the unauthenticated profile.

### 7.4 Conditional retrieval and errors

The v2 endpoint SHOULD preserve ETag and Last-Modified behavior. The ETag MUST change whenever either the record or its proof changes.

The v2 profile MUST retain the documented error envelope and HTTP status mapping from v0.1.1, adding explicit error codes for missing, revoked, expired or unusable signing keys where relevant. Key verification failures MUST NOT cause a server to silently omit the proof and return a record as verified.

## 8. Identity and trust boundaries

FEP 0.2 defines cryptographic provenance, not a global identity authority.

A successful verification proves only that:
1. the signature matches the public key published by the participant origin identified in `iss`;
2. the signed claims bind to the returned record and declared publisher;
3. the key was published by that HTTPS origin under the observed key-set state.

It does NOT prove:
- legal identity of an organisation;
- authority of an individual to act for that organisation;
- that a publisher authorised the participant to publish on its behalf;
- truth or completeness of record content;
- consent, safeguarding suitability or lawful basis;
- endorsement, partnership, reputation or trustworthiness.

Implementations SHOULD present these as separate facts. They MUST NOT create a global trust score or infer endorsement from successful cryptographic verification.

## 9. Security and safeguarding boundaries

FEP 0.2 MUST retain all FEP 0.1.1 privacy and transport requirements, including HTTPS, schema validation, size limits, safe handling of untrusted content, SSRF protections for consumers, and public-only unauthenticated listings.

The following remain out of scope:
- restricted-record authorization;
- end-to-end encryption;
- global identity registry;
- automated trust scoring;
- arbitrary remote URL fetching;
- child personal data, direct beneficiary contact, precise child locations, identifiable images, consent records or safeguarding records in public federation;
- production deployment on the existing Hostinger Business Web Hosting service.

Human review remains mandatory before contact, commitments, resource transfers, or work involving children.

## 10. Migration and interoperability

A v0.2-capable participant SHOULD continue serving v0.1.1 endpoints during migration.

Consumers MUST select an explicitly supported protocol version and MUST NOT infer v0.2 support from a v0.1 discovery document.

The interoperability suite MUST include:
1. valid signature and matching record digest;
2. tampered record body;
3. mismatch between discovery participant ID and signed `iss`;
4. mismatch between signed `publisher_id` and `record.publisher.id`;
5. mismatched record ID or revision;
6. unknown key ID;
7. revoked key and stale key-set cache behavior;
8. expired key;
9. unsupported algorithm and malformed JWS;
10. key rotation overlap and `kid` reuse rejection;
11. v0.1.1 client compatibility;
12. public/unlisted/restricted visibility boundaries;
13. duplicate JSON member and non-I-JSON input rejection;
14. missing, cross-origin or unavailable key-set behavior.

Two independently administered participants MUST complete the interoperability suite before any claim of independent FEP 0.2 federation.

## 11. Implementation sequence

1. Review and approve this protocol proposal and the companion architecture decision.
2. Add language-neutral JSON examples, key-set schema, proof-envelope schema and deterministic signature test vectors.
3. Implement verifier and signer libraries behind explicit interfaces; use maintained JOSE/JCS dependencies.
4. Add v2 read endpoints without changing v1 behavior.
5. Add negative, adversarial, compatibility and two-participant tests.
6. Complete independent security review and deployment design.
7. Deploy only to a separate, supported runtime after explicit authorization.

## 12. Status and limitations

This document is a design proposal. It does not authorize production deployment, publisher write access, restricted records, or Kids & Sparks Hub integration. The cryptographic profile, key lifecycle, revocation semantics, canonicalization and JOSE interoperability require technical review before implementation is treated as stable.

FEP 0.2 remains experimental until the protocol, reference implementation, conformance suite and independent two-participant tests are complete.
