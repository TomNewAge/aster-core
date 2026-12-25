# FEP 0.2 — Interoperability and Security Test Plan

**Status:** Draft plan  
**Scope:** Optional signed-record provenance profile  
**Compatibility baseline:** FEP 0.1.1  
**Test data:** Synthetic records and test-only Ed25519 keys only

## 1. Participants and isolation

- Participant A and Participant B MUST be independently operated for the final federation test.
- Each participant MUST have a distinct HTTPS origin, participant identifier, signing key pair and record store.
- No shared database, shared private key, or shared administrative credential may be used.
- Local two-process tests are useful for development but do not prove independent federation.

## 2. Discovery and compatibility

| ID | Test | Expected result |
|---|---|---|
| FEP2-01 | Fetch v0.2 discovery metadata | Advertised versions and proof profile are structurally valid |
| FEP2-02 | Fetch participant JWKS | Only public keys are returned; key metadata validates; private JWK members are rejected |
| FEP2-03 | Fetch v0.1.1 discovery | Existing response remains compatible |
| FEP2-04 | v0.1.1 client reads v1 endpoints | No v2-only requirement is introduced |
| FEP2-05 | v0.2 client selects v2 | Client does not silently downgrade a required verification profile |
| FEP2-06 | Key endpoint resolves cross-origin | Rejected by this profile |

## 3. Cryptographic proof verification

| ID | Test | Expected result |
|---|---|---|
| FEP2-10 | Valid Ed25519 JWS and matching record digest | `valid` |
| FEP2-11 | Record body modified after signing | `invalid` |
| FEP2-12 | Signed issuer differs from participant ID in discovery | `invalid` |
| FEP2-13 | Signed publisher ID differs from `record.publisher.id` | `invalid` |
| FEP2-14 | Record ID differs from signed subject | `invalid` |
| FEP2-15 | Revision differs from signed revision | `invalid` |
| FEP2-16 | Unknown key ID | `unknown_key` |
| FEP2-17 | Key marked revoked | `revoked_key` |
| FEP2-18 | Key outside validity interval | `expired_key` |
| FEP2-19 | Unsupported algorithm or key type | Reject; never treat as valid |
| FEP2-20 | Malformed JWS or invalid base64url | Reject safely |
| FEP2-21 | Duplicate JSON member names or non-I-JSON input | Reject before canonicalization |
| FEP2-22 | JCS/SHA-256 deterministic record digest vector | Identical digest across implementations |
| FEP2-23 | JCS serialization of protected header and claims | Identical JWS signing input across conforming signers |
| FEP2-24 | JWS payload altered without resigning | Signature verification fails |

### Deterministic fixture

The positive record-digest and Ed25519 JWS fixture is documented in [FEP 0.2 deterministic cryptographic vector](./examples/v0.2/fep-0.2-deterministic-vector.md). It is a single-library-generated draft fixture; reproduction with a second independent JOSE/JCS implementation remains mandatory before interoperability exit criteria can pass.

## 4. Key lifecycle

| ID | Test | Expected result |
|---|---|---|
| FEP2-30 | Planned key rotation with overlap | Both keys verify records within their valid periods |
| FEP2-31 | New signatures use the active key | New proof references the active `kid` |
| FEP2-32 | Revocation is published | Consumers fail closed for revoked-key proofs |
| FEP2-33 | Key is removed without revocation metadata | Consumer does not infer a safe revocation result |
| FEP2-34 | Key-set unavailable before cache expiry | Cached key may be used only within its advertised freshness lifetime |
| FEP2-35 | Key-set unavailable after cache expiry | Result is `unavailable`, never `valid` |
| FEP2-36 | Key-set cache freshness exceeds 300 seconds | Consumer rejects the cache policy or treats the set as stale |
| FEP2-37 | A `kid` is reused for different key material | Rejected |
| FEP2-38 | Retired key used for a new proof | Rejected; retired key cannot sign new records |
| FEP2-39 | Existing proof signed by a retired, unexpired key | Signature may verify as historical; no trusted creation-time claim is made |
| FEP2-3A | Key validity interval has equal or reversed endpoints | JWKS rejected |
| FEP2-3B | Duplicate `kid` values in one key set | JWKS rejected |
| FEP2-3C | Revocation timestamp appears on a non-revoked key | JWKS rejected |
| FEP2-3D | Revoked key has a proof with an earlier `iat` | `revoked_key`; signer-asserted `iat` does not override revocation |

## 5. API and visibility boundaries

| ID | Test | Expected result |
|---|---|---|
| FEP2-40 | List records | Public records only |
| FEP2-41 | Retrieve unlisted record by known key | Retrievable but not listed |
| FEP2-42 | Retrieve restricted record unauthenticated | No restricted content disclosed |
| FEP2-43 | v2 record envelope | Contains record and separate proof object |
| FEP2-44 | Proof changes after a record revision | ETag changes |
| FEP2-45 | Verification fails | Client does not display record as verified |
| FEP2-46 | Unsupported proof profile | Explicit `unsupported` result |

## 6. Threat and robustness tests

- Reject unsupported JOSE algorithms, `none`, malformed protected headers and unexpected critical headers.
- Enforce request and response size limits.
- Reject malformed discovery and key-set documents, including duplicate `kid` values, invalid validity intervals and inconsistent revocation metadata.
- Retired keys MUST NOT be used for new signatures; historical verification MUST NOT be presented as trusted proof of signing time.
- Do not follow arbitrary URLs embedded in records.
- Consumer outbound fetches must defend against SSRF, redirects to private addresses and DNS rebinding.
- Do not log bearer tokens, private keys, full sensitive records or child-related personal information.
- Ensure verification failure cannot silently fall back to an unverified success state.
- Verify rate limits and abuse controls at the deployment boundary before public operation.

## 7. Safeguarding test data

Use synthetic organisation and project records only. Never use children's names, direct contact details, precise school or home locations, identifiable images, consent records or safeguarding material.

Unlisted is not confidential. Restricted records remain outside the unauthenticated v0.2 profile.

## 8. Exit criteria

A v0.2 implementation may be considered ready for independent interoperability review only when:
- protocol, discovery, key-set and proof-envelope schemas agree;
- deterministic JCS and JWS test vectors pass across at least two implementations;
- all negative verification and key lifecycle tests pass;
- v0.1.1 compatibility tests pass;
- public/unlisted/restricted visibility tests pass;
- threat-model findings are resolved or explicitly accepted;
- deployment, backup, monitoring, rate limiting and safe logging are documented;
- two independently administered participants complete the test suite.

Passing this plan does not prove legal identity, truthfulness, consent, safeguarding suitability, or general trustworthiness. It proves only the tested cryptographic and protocol behavior.
