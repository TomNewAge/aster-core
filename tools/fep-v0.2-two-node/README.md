# FEP 0.2 Two-Node Federation Demonstrator

## Purpose

This demonstrator composes the FEP 0.2 reference components in a synthetic two-participant scenario. It exercises Ed25519 proof creation, JWKS resolution, local participant trust-anchor checks, key policy evaluation, signature verification, and record-digest binding.

## What it demonstrates

- Two independently generated Ed25519 key pairs and distinct participant identifiers.
- A local trust anchor for each remote participant, binding participant ID, HTTPS origin, same-origin JWKS URI, and SHA-256 public-key fingerprint.
- Bidirectional proof verification through the existing FEP verification engine.
- One-way trust semantics: a participant without a local trust anchor is rejected as unknown.
- Tampering detection: modifying a record after signing causes the digest claim binding to fail.

## Run

From the repository root:

```sh
cd tools/fep-v0.2-two-node
npm install --no-save --package-lock=false --ignore-scripts --no-audit --no-fund
cd ../fep-v0.2-verification
npm install --no-save --package-lock=false --ignore-scripts --no-audit --no-fund
cd ../..
node tools/fep-v0.2-two-node/demo.mjs
```

The GitHub Actions workflow `.github/workflows/fep-v0.2-two-node.yml` runs this demonstration on relevant changes.

## Security and scope limitations

This is a deterministic-structure, synthetic integration demonstration, not a production federation deployment.

- JWKS responses are supplied by in-memory mock fetch implementations; no HTTP request crosses a network.
- The two participants are created within one Node.js process; they are not independent operating-system processes.
- The trust-anchor records are constructed locally in the demonstration. The code does not authenticate the human or institutional process that approves an anchor.
- No DNS/IP egress protections, TLS deployment, service authentication, rate limiting, persistent audit log, key storage, or operational monitoring is exercised.
- Generated private keys are ephemeral test material and are not written to fixtures or logs.
- The demonstration does not establish legal identity, institutional authority, factual truth, consent, or broader participant reputation.

A successful workflow establishes only that this synthetic composition executes as expected under the tested conditions. It is not a security certification or production-readiness approval.

## Next engineering gate

The next step is a separate-process HTTP integration harness with two independently launched local services, explicit network boundaries, real JWKS HTTP retrieval, and negative tests for unavailable endpoints, origin mismatch, key substitution, and record tampering. Deployment hardening and an authenticated trust-anchor provisioning process remain separate requirements.
