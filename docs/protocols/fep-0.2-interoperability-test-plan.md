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
| FEP2-02 | Fetch participant JWKS | Only public keys are returned; key metadata validates |
| FEP2-03 | Fetch v0.1.1 discovery | Existing response remains compatible |
| FEP2-04 | v0.1.1 client reads v1 endpoints | No v2-only requirement is introduced |
| FEP2-05 | v0.2 client selects v2 | Client does not silently downgrade a required verification profile |

## 3. Cryptographic proof verification

| ID | Test | Expected result |
|---|---|---|
| FEP2-10 | Valid Ed25519 JWS and matching record digest | `valid` |
| FEP2-11 | Record body modified after signing | `invalid` |
| FEP2-12 | Publisher ID differs from signed issuer | `invalid` |
| FEP2-13 | Record ID differs from signed subject | `invalid` |
| FEP2-14 | Revision differs from signed revision | `invalid` |
| FEP2-15 | Unknown key ID | `unknown_key` |
| FEP2-16 | Key marked revoked | `revoked_key` |
| FEP2-17 | Key outside validity interval | `expired_key` |
| FEP2-18 | Unsupported algorithm or key type | Reject; never treat as valid |
| FEP2-19 | Malformed JWS or invalid base64url | Reject safely |
| FEP2-20 | Duplicate JSON member names | Reject before canonicalization |
| FEP2-21 | JCS/SHA-256 deterministic test vector | Identical digest across implementations |

## 4. Key lifecycle

| ID | Test | Expected result |
|---|---|---|
| FEP2-30 | Planned key rotation with overlap | Both keys verify records within their valid periods |
| FEP2-31 | New signatures use the active key | New proof references the active `kid` |
| FEP2-32 | Revocation is published | Consumers fail closed for revoked-key proofs |
| FEP2-33 | Key is removed without revocation metadata | Consumer does not infer a safe revocation result |
| FEP2-34 | Key-set unavailable | Result is `unavailable`, never `valid` |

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
- Reject malformed discovery and key-set documents.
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
