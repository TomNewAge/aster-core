# Protocols

**Current compatibility baseline:** ASTER-CORE Federated Exchange Protocol (FEP) 0.1.1  
**Next proposal:** FEP 0.2-draft — identity and cryptographic provenance  
**Initial application:** The Humanity Project

## Documents

- [Federated Exchange Protocol 0.1](./federated-exchange-protocol-v0.1.md) — original discovery, read API, pagination, updates, errors, privacy, trust and conformance profile.
- [FEP 0.2 normative interoperability contract](./fep-v0.2-normative-contract.md) — proposed binding rules for identities, canonicalization, JWS claims, key lifecycle, API errors and conformance.
- [FEP 0.2 draft proposal](./federated-exchange-protocol-v0.2-draft.md) — optional Ed25519/JWS record proofs, participant key discovery, key lifecycle and v2 read envelope.
- [FEP 0.2 OpenAPI draft](./openapi-v0.2-draft.yaml) — proposed discovery, key-set, listing and signed-record read endpoints.
- [FEP 0.2 interoperability test plan](./fep-0.2-interoperability-test-plan.md) — cryptographic, compatibility, key lifecycle, visibility and two-participant tests.
- [FEP 0.2 independent conformance kit](./fep-v0.2-conformance-kit.md) — portable fixtures, independent verifier requirements, execution/reporting procedure and certification boundaries.
- [OpenAPI 0.1 description](./openapi.yaml) — machine-readable description of the experimental FEP 0.1 read interface.
- [FEP 0.1 interoperability test plan](./fep-0.1-interoperability-test-plan.md) — two-participant verification plan for the existing profile.
- [Example messages](./examples/) — discovery, list and error response examples.

## Status and boundaries

FEP 0.1.1 remains the compatibility baseline. FEP 0.2 is a draft proposal and is not implemented or approved for production.

The existing v0.1.1 read profile remains unchanged. FEP 0.2 proposes an opt-in versioned read profile with signed record proofs. Protocol version and Humanity Record schema version remain distinct.

The v0.2 proof and key-set schemas are indexed in [the schema directory](../schemas/README.md). Neither protocol version establishes legal identity, truth, consent, safeguarding suitability or general trust.

No implementation should claim independent federation until two genuinely independent organisations complete and document the applicable interoperability tests.

Publisher write routes, restricted-record authorization, end-to-end encryption, global identity directories and trust scores remain outside the initial v0.2 scope.
