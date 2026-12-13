# ADR-0008: FEP 0.2 identity and provenance profile

- Status: Proposed
- Date: 2026-12-13
- Decision owners: ASTER-WAY maintainers
- Scope: FEP protocol evolution from the 0.1.1 compatibility baseline

## Context

FEP 0.1.1 provides experimental HTTPS discovery, public record listing, public/unlisted record retrieval, pagination, conditional requests and schema validation. It deliberately does not verify participant identity, sign records, authorize restricted records or establish a global trust framework.

The repository contains a Python reference implementation and an optional bearer-token publisher extension. That extension is a local prototype capability, not a standardized FEP write API or a production multi-tenant authorization system.

ASTER-CORE's production Node.js service is a separate minimal service. The current Hostinger Business Web Hosting environment has not been approved as a persistent Python FEP runtime with durable database storage.

## Decision proposal

Develop FEP 0.2 as an opt-in, read-only cryptographic provenance profile while preserving FEP 0.1.1 compatibility.

1. Keep the existing v1 discovery and read endpoints unchanged.
2. Add a versioned v2 read interface; do not silently change v1 response shapes.
3. Use Ed25519 through the JOSE `EdDSA` profile for record proofs.
4. Hash the complete record after RFC 8785 JSON Canonicalization Scheme processing, using SHA-256.
5. Publish participant public signing keys through a JWKS-compatible well-known endpoint.
6. Bind the JWS issuer to the participant ID in that participant's discovery document, and carry the record's publisher ID in a separate signed claim. A participant may publish on behalf of multiple publishers; the signature does not prove publisher authorisation.
7. Define key rotation, explicit revocation metadata, bounded key-set caching and fail-closed verification outcomes.
8. Keep v2 read-only. Do not standardize or expose publisher write routes in this phase.
9. Keep restricted-record authorization, end-to-end encryption, global directories, trust scores and automated decisions out of scope.
10. Keep protocol contracts vendor-neutral and independent from Node.js, Python, MCP, OpenAI, Hostinger and any database.

## Compatibility

- FEP 0.1.1 remains a supported compatibility profile.
- Humanity Record Schema 0.1 remains usable inside the v2 response envelope.
- Protocol version and record schema version remain distinct.
- A v0.1.1 consumer must not be required to understand JWS proofs.
- A v2 consumer must fail closed when verification is unavailable or unsupported.

## Security consequences

Positive:
- Consumers can detect record-body changes after signing.
- The proof binds participant ID, publisher ID, record ID, revision and record digest.
- Key rotation and revocation become explicit protocol concepts.
- Cryptographic verification is not misrepresented as organisational trust.

Risks and limitations:
- A key published by an HTTPS origin is still a self-asserted key unless independently anchored.
- Origin compromise can affect both key publication and record publication.
- A signer-asserted `iat` is not a trusted timestamp.
- Key-set caching bounds ordinary revocation visibility but cannot promise instantaneous global revocation.
- Cryptographic correctness depends on maintained libraries and interoperable test vectors.

## Safeguarding and privacy

- Public federation must not contain children's names, direct contact details, precise locations, identifiable images, consent records or safeguarding material.
- Unlisted records are not confidential.
- Restricted records remain unavailable to unauthenticated v2 endpoints.
- Human review remains required before contact, commitments, transfers of resources or work involving children.
- No Kids & Sparks Hub integration is included in this decision.

## Runtime and deployment boundary

The FEP 0.2 protocol specification and schemas are language-neutral. The reference implementation remains separate from the Node.js production API.

No Python child process is to be embedded in the Node.js web process. No FEP runtime is to be deployed to the current Hostinger Business Web Hosting service until durable storage, process lifecycle, HTTPS routing, monitoring, backup/restore and resource limits have been independently confirmed.

## Consequences and next decisions

Before implementation:
1. Review the protocol proposal and cryptographic profile.
2. Validate the selected JOSE/JCS libraries and test-vector format.
3. Define key bootstrap, rotation, revocation and cache behavior precisely.
4. Define v2 discovery and error schemas.
5. Complete a threat model and independent security review.

This ADR is a proposal, not an approval for production deployment or a claim that FEP 0.2 is secure or complete.
