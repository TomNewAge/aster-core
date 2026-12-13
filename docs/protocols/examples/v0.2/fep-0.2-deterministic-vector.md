# FEP 0.2 deterministic cryptographic fixture

**Status:** Synthetic interoperability fixture — draft  
**Purpose:** Exercise the proposed record digest, JCS serialization, Ed25519 JWS signing input and verifier behavior.  
**Security:** The private seed below is intentionally public test material. It MUST NEVER be reused, promoted, or accepted in production.

This fixture uses ASCII-only strings, integer-only JSON numbers, no duplicate object members and a deliberately small Humanity Record 0.1 example. Its canonical JSON strings are shown explicitly so implementations can compare bytes, not merely parsed objects.

## 1. Synthetic record

```json
{
  "created_at": "2026-12-01T00:00:00Z",
  "id": "https://participant-a.example/records/initiative/001",
  "language": "en",
  "publisher": {
    "id": "https://publisher.example/organisation",
    "name": "Synthetic Publisher"
  },
  "revision": 1,
  "schema_version": "0.1",
  "status": "active",
  "summary": "Synthetic FEP 0.2 interoperability fixture.",
  "title": "Example initiative",
  "type": "initiative",
  "updated_at": "2026-12-02T00:00:00Z",
  "visibility": "public"
}
```

## 2. Canonical record bytes (UTF-8)

The following is the exact single-line JCS representation for this fixture:

```text
{"created_at":"2026-12-01T00:00:00Z","id":"https://participant-a.example/records/initiative/001","language":"en","publisher":{"id":"https://publisher.example/organisation","name":"Synthetic Publisher"},"revision":1,"schema_version":"0.1","status":"active","summary":"Synthetic FEP 0.2 interoperability fixture.","title":"Example initiative","type":"initiative","updated_at":"2026-12-02T00:00:00Z","visibility":"public"}
```

- SHA-256 digest, base64url without padding: `NbkCeHQzqj_ieM2vmMhCglFBTSC9g6YvCaTwCZUgvuQ`
- Digest formula: `BASE64URL(SHA-256(JCS(record)))`

## 3. Public test key

The public key is an Ed25519 OKP JWK. The seed used to create this fixture is public test material only.

```json
{
  "kty": "OKP",
  "crv": "Ed25519",
  "use": "sig",
  "alg": "EdDSA",
  "kid": "participant-a-test-key-1",
  "x": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
}
```

Test-only 32-byte seed (hex): `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`

## 4. Protected header and claims

Canonical protected header JSON:

```text
{"alg":"EdDSA","kid":"participant-a-test-key-1","typ":"ASTER-FEP-RECORD-PROOF"}
```

Canonical claims JSON:

```text
{"iat":1796083200,"iss":"https://participant-a.example","protocol":"aster-fep","protocol_version":"0.2","publisher_id":"https://publisher.example/organisation","record_digest":"NbkCeHQzqj_ieM2vmMhCglFBTSC9g6YvCaTwCZUgvuQ","revision":1,"sub":"https://participant-a.example/records/initiative/001"}
```

Expected bindings:
- `iss` equals the participant ID advertised by Participant A discovery.
- `publisher_id` equals `record.publisher.id`.
- `sub` equals `record.id`.
- `revision` equals `record.revision`.
- `record_digest` equals the digest in section 2.

## 5. JWS Compact Serialization

The expected compact JWS for the canonical protected header and claims above is:

```text
eyJhbGciOiJFZERTQSIsImtpZCI6InBhcnRpY2lwYW50LWEtdGVzdC1rZXktMSIsInR5cCI6IkFTVEVSLUZFUC1SRUNPUkQtUFJPT0YifQ.eyJpYXQiOjE3OTYwODMyMDAsImlzcyI6Imh0dHBzOi8vcGFydGljaXBhbnQtYS5leGFtcGxlIiwicHJvdG9jb2wiOiJhc3Rlci1mZXAiLCJwcm90b2NvbF92ZXJzaW9uIjoiMC4yIiwicHVibGlzaGVyX2lkIjoiaHR0cHM6Ly9wdWJsaXNoZXIuZXhhbXBsZS9vcmdhbmlzYXRpb24iLCJyZWNvcmRfZGlnZXN0IjoiTmJrQ2VIUXpxal9pZU0ydm1NaENnbEZCVFNDOWc2WXZDYVR3Q1pVZ3Z1USIsInJldmlzaW9uIjoxLCJzdWIiOiJodHRwczovL3BhcnRpY2lwYW50LWEuZXhhbXBsZS9yZWNvcmRzL2luaXRpYXRpdmUvMDAxIn0.fnM0m-4YszNFMkAb0ionqkdb64y77sZfLXLzaWAaMrtaeiHPlus4Q8j3AUVBND9kMQNAxyMyPclNqqulr_ehCA
```

The signing input is the ASCII byte sequence `BASE64URL(UTF8(JCS(protected-header))) + "." + BASE64URL(UTF8(JCS(claims)))`. The third compact segment is the Ed25519 signature.

## 6. Reproduction procedure

A reproducer MUST:
1. Parse the record while rejecting duplicate JSON object member names.
2. Enforce the RFC 8785 / I-JSON input constraints.
3. Produce the exact canonical record bytes shown above.
4. Compute SHA-256 and base64url-encode without padding.
5. Serialize the protected header and claims independently using JCS.
6. Construct the JWS signing input from the two base64url segments.
7. Sign with Ed25519 using the public test seed above, or verify the published JWS using only the public JWK.
8. Check all four identity/revision bindings and the record digest independently of the signature result.

A verifier should return `valid` for the exact record, claims, key and token in this document. It MUST return `invalid` after changing the record body, digest, issuer, publisher ID, subject, revision, protected header or signature.

## 7. Required negative variants

Implementations should derive negative test cases from this fixture without changing the published positive vector:

- Modify `summary` while retaining the original proof: digest mismatch, `invalid`.
- Change `publisher_id` but retain the signature: signature/claim mismatch, `invalid`.
- Verify against a different public key: `invalid`.
- Use an unknown `kid`: `unknown_key`.
- Mark the published key revoked: `revoked_key`.
- Make the key-set stale and unavailable: `unavailable`, never `valid`.
- Add a duplicate JSON member to the raw record input: reject before canonicalization.

## 8. Validation status

The positive vector was generated using Python's maintained `cryptography` Ed25519 implementation and a deterministic test-only seed. The signature was verified locally with the corresponding public key.

**Independent validation:** the published digest and compact JWS have been reproduced and verified by a separate Node.js implementation using the pinned `canonicalize` JCS package and `jose` library. The CI verifier also rejects a modified record, a different public key and an altered JWS payload. Schema validation of the companion JSON fixtures is performed separately by the FEP 0.2 schema-validation workflow.
