# FEP 0.2 — Interoperability Vector Catalogue 1.0

- **Status:** Initial cross-implementation evidence recorded; catalogue incomplete
- **Vector set:** `fep-v0.2-interoperability-vector-1.0.json`
- **Scope:** Deterministic JCS/SHA-256 record digest and Ed25519 compact JWS proof validation
- **Implementations:** Node.js (canonicalize + jose); Python (rfc8785 + cryptography)
- **Safety:** Synthetic record and public test key only; no private key or participant data

## 1. Purpose

This catalogue identifies the shared fixture and the checks currently executed by both independent implementations. It distinguishes a check implemented in source from a CI result actually observed. It is not a declaration of full FEP 0.2 conformance.

## 2. Shared fixture

Path: `tests/fixtures/fep-v0.2-interoperability-vector-1.0.json`

The fixture contains:
- one synthetic public record;
- its expected JCS/SHA-256 digest;
- one Ed25519 public JWK;
- one compact JWS proof;
- required claim names;
- a preliminary list of negative-case categories.

The fixture does not contain a private key. The signed proof is fixed test data.

## 3. Evidence register

| Case | Expected behavior | Node.js | Python | Evidence / qualification |
|---|---|---|---|---|
| VEC-001 valid record digest | JCS + SHA-256 equals fixture digest | PASS | PASS | Node run 51829989705; Python run 51829989719 |
| VEC-002 valid Ed25519 compact JWS | Verify signature with fixture public key | PASS | PASS | Same two runs |
| VEC-003 claim bindings | Validate issuer, subject, publisher, revision, digest and protocol claims | PASS | PASS | Same two runs |
| VEC-004 altered record | Digest no longer matches signed claim | PASS | PASS | Node computes altered digest; Python rejects digest binding |
| VEC-005 altered signature | Signature verification fails | PASS | PASS | Same two runs |
| VEC-006 unsupported algorithm | Reject `none` / non-EdDSA algorithm | PASS | PASS | Same two runs |
| VEC-007 wrong JWK curve | Reject X25519 where Ed25519 is required | PASS | PASS | Same two runs |
| VEC-008 duplicate JSON member | Reject ambiguous JSON object members | PASS | PASS | Both implementations test duplicate-member rejection |
| VEC-009 malformed compact JWS / base64url | Reject malformed structure or encoding | PASS | PARTIAL | Node tests malformed compact forms and canonical base64url; Python validates strict base64url and three-part structure but does not yet share every malformed input case |
| VEC-010 incompatible JWK profile | Reject wrong type, algorithm, use or missing key material | PASS | PARTIAL | Node profile validator covers these cases; Python currently covers wrong curve and core Ed25519 profile checks |

**CI evidence**
- Node.js run [51829989705](https://github.com/TomNewAge/aster-core/actions/runs/51829989705), commit `71733b5f5d3e4356ff5c4a8292843577706aa027`: success.
- Python run [51829989719](https://github.com/TomNewAge/aster-core/actions/runs/51829989719), commit `71733b5f5d3e4356ff5c4a8292843577706aa027`: success.

PASS means the corresponding check passed in that implementation's current workflow. PARTIAL means related checks exist, but identical inputs and identical assertions are not yet exercised by both implementations. The two workflows passing does not mean every row is fully cross-implementation equivalent.

## 4. Shared negative corpus 1.0

A second fixture, `tests/fixtures/fep-v0.2-negative-cases-1.0.json`, now defines 16 stable negative-case IDs and operation names. Both verifier test suites load this file, validate the expected rejection category and severity, and dispatch the same operation identifiers. Five additional cases carry cryptographically valid Ed25519 proofs whose claims deliberately mismatch the record context:

| ID | Shared operation | Expected rejection |
|---|---|---|
| NEG-001 | Alter record title | Digest mismatch |
| NEG-002 | Alter signature byte | Invalid signature |
| NEG-003 | Duplicate payload member | Duplicate JSON member |
| NEG-004 | Unsupported `none` algorithm | Unsupported algorithm |
| NEG-005 | Wrong JWK curve (X25519) | Unsupported JWK profile |
| NEG-006 | Malformed compact JWS segment count | Malformed JWS |
| NEG-007 | Invalid base64url character | Invalid encoding |
| NEG-008 | Wrong JWK key type | Unsupported JWK profile |
| NEG-009 | Wrong JWK algorithm | Unsupported JWK profile |
| NEG-010 | Wrong JWK use | Unsupported JWK profile |
| NEG-011 | Missing JWK public material | Unsupported JWK profile |
| NEG-012 | Signed wrong issuer | Issuer mismatch |
| NEG-013 | Signed wrong subject | Subject mismatch |
| NEG-014 | Signed wrong publisher | Publisher mismatch |
| NEG-015 | Signed wrong revision | Revision mismatch |
| NEG-016 | Signed wrong record digest | Digest mismatch |

The 16-case corpus passed in Node.js workflow [51838069066](https://github.com/TomNewAge/aster-core/actions/runs/51838069066), run #236, on commit `0af5484ac49427a5be3b79073edb9b747d1a8dc2`. The Python implementation passed the same 16-case corpus in workflow [51838077773](https://github.com/TomNewAge/aster-core/actions/runs/51838077773), run #21, on commit `0861f9895dfcf659f84878719e5c4cf575974662`. Python run [51838124810](https://github.com/TomNewAge/aster-core/actions/runs/51838124810), run #22, passed on commit `9c823d50383e0c59d38b47fae403de9562a7e3c7`; it additionally asserts that case IDs and operation names are unique.

The corpus is shared at the definition level, but some language-specific assertion mechanisms differ. Future increments should align exact rejection categories and error semantics, not only test names.

## 5. Important boundaries

This evidence establishes only the checks listed above for the recorded commit and synthetic fixture. It does not establish:
- complete JOSE/JWS or JCS conformance;
- runtime JWKS discovery, cache freshness, rotation or revocation behavior;
- participant identity, institutional authority, delegation or legal status;
- truthfulness, consent, safeguarding or privacy suitability;
- two independently administered network participants;
- production readiness or security certification.

The `iat` claim remains a signer assertion, not an independently trusted timestamp.

## 6. Next catalogue increments

1. Add independently testable JWKS lifecycle vectors for active, retired, revoked, unknown and stale key states.
2. Add resolver failure vectors for unavailable endpoints, invalid content types, redirects, oversized responses and same-origin violations.
3. Extend the shared corpus to strict JSON edge cases and malformed JWK encodings where both implementations can express the same contract.
4. Record exact implementation commit, fixture version and CI run for every catalogue update.

## 7. Interoperability exit rule

The cross-implementation gate remains open until both implementations consume the same versioned positive and negative case corpus and produce the agreed result for every applicable case. A single shared positive proof plus independently authored negative tests is useful initial evidence, not completion of that gate.
