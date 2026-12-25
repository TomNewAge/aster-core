# FEP 0.2 Participant Trust Bootstrap 1.0

- **Status:** Proposed — design specification for isolated two-node demonstrator
- **Date:** 2026-12-26
- **Scope:** Initial technical trust establishment between independent FEP participants
- **Related documents:** ADR-0009; ASTER-CORE Threat Model 1.0; Security Test Plan 1.0; FEP 0.2 draft
- **Security boundary:** This specification establishes a technical trust anchor only. It does not establish legal identity, institutional legitimacy, delegated authority, factual accuracy or consent.

## 1. Purpose

A federated verifier needs a safe way to decide which participant origin and public-key set it is willing to verify. HTTPS and a syntactically valid JWKS do not, by themselves, establish that a remote endpoint is the intended participant.

This document defines a minimal bootstrap model for the first two-node demonstrator. It deliberately avoids a central identity provider, global trust score, blockchain or automatic trust-on-first-use.

## 2. Terms

- **Participant ID:** Stable protocol identifier assigned to a participant in its own namespace.
- **Participant origin:** Canonical HTTPS origin used by the participant's FEP services.
- **JWKS URI:** Same-origin HTTPS endpoint publishing the participant's public keys.
- **Trust anchor:** Locally approved tuple binding a participant ID and origin to an expected initial public-key fingerprint.
- **Key fingerprint:** SHA-256 digest of the canonical public JWK representation, excluding private members and transport-specific metadata.
- **Bootstrap approver:** Person or process authorised by the local node operator to add or remove a trust anchor.

## 3. Bootstrap model

### 3.1 Out-of-band verification

For the initial demonstrator, a participant is added only after the receiving node's operator verifies the participant details through a separate authenticated channel.

The details to compare are:

1. Participant ID.
2. Canonical HTTPS origin.
3. Same-origin JWKS URI.
4. SHA-256 fingerprint of the intended public Ed25519 JWK.
5. Verification date, approver and evidence reference.

The separate channel may be an in-person exchange, an authenticated organisational communication channel or another independently verified channel agreed by both operators. A link or key fetched from the endpoint being enrolled is not independent evidence.

### 3.2 Local trust-anchor record

Each node maintains its own trust-anchor configuration. A minimal record contains:

- participant_id
- origin
- jwks_uri
- key_fingerprint
- fingerprint_algorithm (fixed to sha-256 in this profile)
- approved_at
- approved_by
- status (active or suspended)
- evidence_reference (non-secret reference; no personal or sensitive evidence payload)

Trust anchors are local configuration, not records automatically accepted from remote participants. They must be version-controlled or otherwise change-audited without exposing secrets.

### 3.3 Exact binding

The verifier MUST ensure that the participant ID, origin and JWKS URI being used match the locally approved trust anchor. The JWKS URI MUST remain same-origin with the participant origin and use HTTPS.

The received public JWK selected for verification MUST match the approved fingerprint when the key is first enrolled. Subsequent key changes MUST follow the rotation procedure in section 5; a changed key must never be silently accepted merely because it appears in a fresh JWKS response.

## 4. Explicit non-goals

Bootstrap does not prove that the participant is a legally registered organisation, that a named person is authorised to represent it, or that its published content is true. Those claims require separate evidence and verification procedures.

A successful TLS connection proves neither participant identity nor institutional authority. A valid Ed25519 signature proves control of the corresponding private key for the signed content, not the truth of that content.

Trust anchors are local decisions. Participant A approving B does not cause B to approve A, and does not create a global trust relationship.

## 5. Key rotation and compromise

### 5.1 Planned rotation

A planned rotation requires an independently authenticated notice from the participant operator. The receiving operator verifies the replacement public-key fingerprint out of band before updating the trust anchor or its authorised key set.

During an explicitly approved overlap, both the retiring and replacement keys may be accepted according to the FEP key lifecycle policy. The existing policy still applies: retired keys cannot sign new proofs, historical verification is permitted only under the documented policy, and revoked keys are always rejected.

### 5.2 Unexpected key change

If a JWKS response presents a key that is not covered by the current trust anchor or an approved rotation record, the verifier MUST return a non-success trust/bootstrap outcome. It MUST NOT auto-enrol the new key.

### 5.3 Suspension and compromise

A local operator can suspend a participant trust anchor. A suspended participant is not eligible for normal verification until an authorised review reinstates it.

If a participant signing key is suspected compromised, the receiving node must suspend the affected trust relationship or key according to its incident procedure, obtain an independently authenticated status update, and record the decision. Key revocation remains distinct from ordinary retirement.

## 6. Failure behavior

The implementation MUST fail closed for:

- participant ID mismatch;
- origin mismatch;
- JWKS URI outside the approved origin;
- fingerprint mismatch without an approved rotation;
- suspended trust anchor;
- missing or malformed bootstrap configuration;
- inability to establish the required trust state.

The system must distinguish bootstrap/trust failure from cryptographic signature failure and network unavailability. It must not report a proof as valid when the trust anchor is unknown, suspended or inconsistent.

## 7. Privacy and audit

Audit records should retain the participant ID, action, outcome, timestamp, approver identity or service principal, configuration revision and non-sensitive evidence reference.

Do not store private keys, access tokens, private correspondence, children's data, personal contact details or the contents of sensitive verification evidence in the trust-anchor record or routine logs.

## 8. Demonstrator acceptance tests

| ID | Scenario | Expected result |
|---|---|---|
| TB-01 | Enrol a participant using an independently verified matching fingerprint | Trust anchor is created locally and recorded |
| TB-02 | Connect to the enrolled origin with matching participant ID and key fingerprint | Bootstrap check succeeds |
| TB-03 | Present a different participant ID at the enrolled origin | Rejected with participant mismatch |
| TB-04 | Present the enrolled participant ID from a different origin | Rejected with origin mismatch |
| TB-05 | Present an unexpected replacement key | Rejected; no automatic enrolment |
| TB-06 | Approve a replacement fingerprint through the defined out-of-band procedure | Rotation record is accepted and auditable |
| TB-07 | Suspend a trust anchor | Verification is denied with a distinct suspended-trust outcome |
| TB-08 | Restore network access after a failed fetch without changing the trust anchor | Resolver may retry; no trust state is silently changed |
| TB-09 | Participant A approves B but B has not approved A | A-to-B trust exists only; no reciprocal trust is inferred |
| TB-10 | Valid signature from a technically trusted participant contains a false statement | Signature may verify; no factual-truth claim is made |

These are proposed acceptance scenarios. They are not recorded as executed tests.

## 9. Two-node demonstrator sequence

1. Generate independent Ed25519 test key pairs for Node A and Node B in an isolated environment.
2. Exchange participant IDs, HTTPS origins, JWKS URIs and public-key fingerprints through a separate authenticated channel.
3. Configure A's local trust anchor for B and B's local trust anchor for A independently.
4. Publish one synthetic public record on each node.
5. Retrieve and verify the other node's record using the existing resolver, policy evaluator and verification engine.
6. Change one record byte and confirm digest/signature rejection.
7. Test unexpected key substitution, approved rotation, revocation and network outage.
8. Preserve reproducible test evidence and record limitations.

No real participant secrets, personal data or children's data may be used.

## 10. Open questions for a later ADR

The following are intentionally not decided here:

- a portable signed participant descriptor format;
- institutional identity evidence and delegation;
- automated trust-anchor distribution;
- multi-party approval or threshold governance for trust changes;
- transparency-log integration for trust-anchor changes;
- recovery and dispute procedures across organisations.

These require separate design and security review. They must not be inferred from this bootstrap profile.

## 11. Security statement

The initial federation is built from explicit, independently approved local trust anchors. It does not assume that a network connection, directory listing or self-published key creates trust.

**Trust is local, explicit, reviewable and revocable. Verification remains independent.**
