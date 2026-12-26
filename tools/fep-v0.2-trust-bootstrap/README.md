# FEP 0.2 participant trust bootstrap evaluator

This directory contains a dependency-free local policy evaluator for explicit participant trust anchors.

## Scope

- Computes an RFC 7638-style SHA-256 JWK thumbprint for public Ed25519 OKP keys.
- Binds a participant ID, canonical HTTPS origin and same-origin JWKS URI to a locally configured trust anchor.
- Rejects unknown, duplicate, suspended or malformed trust anchors.
- Rejects unexpected public-key fingerprints and does not auto-enrol replacement keys.
- Returns explicit outcomes for trust failures.

## Deliberate limitations

This component does not fetch JWKS, perform DNS/IP validation, establish institutional or legal identity, verify signatures, authenticate bootstrap approvers, distribute trust anchors or implement key rotation approval. It assumes the trust-anchor configuration was provisioned and reviewed through an independent authenticated process. It is an isolated reference component, not production-ready.

Run tests:

```sh
node --test tools/fep-v0.2-trust-bootstrap/bootstrap.test.mjs
```

## Explicit key rotation evaluation

`evaluateApprovedKeyRotation` checks a proposed Ed25519 public key against a locally provisioned approval record. The record must bind the participant ID, canonical origin, JWKS URI, previous-key fingerprint and proposed-key fingerprint. It must include an approval ID, approval time, effective time and an explicit `approved` status.

The evaluator fails closed for pending or mismatched approvals, a changed current key, suspended participants, approvals that have not yet become effective, and expired approvals. It returns `rotation_approved` only when the local approval matches both key fingerprints. The result explicitly requires a separate local trust-anchor update; the evaluator does not mutate the anchor or automatically trust a newly published key.

**Important governance boundary:** this pure evaluator does not authenticate the approver, verify an approval signature, or establish that the approval record was legitimately authorised. The host application must authenticate and persist the approval through an independent local governance process before passing it to this evaluator. Key overlap and retirement/revocation publication remain responsibilities of the JWKS/key-policy lifecycle and the participant's operational procedure.
