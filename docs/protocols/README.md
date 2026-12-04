# Protocols

**Current proposal:** ASTER-CORE Federated Exchange Protocol (FEP) 0.1-draft  
**Initial application:** The Humanity Project

## Documents

- [Federated Exchange Protocol 0.1](./federated-exchange-protocol-v0.1.md) — discovery, read API, pagination, updates, errors, privacy, trust and conformance.
- [OpenAPI description](./openapi.yaml) — machine-readable description of the experimental HTTP read interface.
- [Interoperability test plan](./fep-0.1-interoperability-test-plan.md) — proposed two-participant verification.
- [Example messages](./examples/) — discovery, list and error response examples.

## Status and boundaries

FEP 0.1 is an experimental read-and-discovery proposal, not a production-ready protocol or Internet standard. It does not define a write API, identity verification, restricted-record authorization, cryptographic signatures, end-to-end encryption, a trust system or a global participant directory.

The protocol builds on the Humanity Project record schemas in `docs/schemas/`. Protocol version and record schema version are distinct.

No implementation should claim independent federation until two genuinely independent organisations have completed and documented the interoperability test.
