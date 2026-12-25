# FEP 0.2 Two-Node Federation Demonstrator

## Purpose

This demonstrator launches two independent Node.js child processes. Each process owns an ephemeral Ed25519 key pair and exposes a local HTTP JWKS endpoint and a synthetic record/proof endpoint. The parent process retrieves each record and verifies the remote proof through the FEP 0.2 reference components. It exercises Ed25519 proof creation, JWKS resolution, local participant trust-anchor checks, key policy evaluation, signature verification, and record-digest binding.

## What it demonstrates

- Two independently launched Node.js processes, each generating its own Ed25519 key pair and participant identifier.
- Separate loopback HTTP listeners serving each node's JWKS and record/proof.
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

- The two services communicate over loopback HTTP. A test-only adapter maps the protocol's logical HTTPS participant origins to the local HTTP ports because the reference resolver correctly requires HTTPS origins.
- TLS is not exercised; this is not an HTTPS deployment test.
- The two participant services are independent child processes, but they run on one test host and are orchestrated by one parent process.
- The trust-anchor records are constructed locally in the demonstration. The code does not authenticate the human or institutional process that approves an anchor.
- No DNS/IP egress protections, TLS deployment, service authentication, rate limiting, persistent audit log, key storage, or operational monitoring is exercised.
- Generated private keys are ephemeral test material and are not written to fixtures or logs.
- The demonstration does not establish legal identity, institutional authority, factual truth, consent, or broader participant reputation.

A successful workflow establishes only that this local, synthetic, separate-process HTTP composition executes as expected under the tested conditions. It is not a security certification or production-readiness approval.

## Next engineering gate

The next step is transport hardening: add TLS-capable test fixtures, explicit origin and endpoint failure cases, key substitution tests against fetched JWKS, and bounded request/response behavior. Production DNS/IP egress protections and authenticated trust-anchor provisioning remain separate requirements. Deployment hardening and an authenticated trust-anchor provisioning process remain separate requirements.
