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
