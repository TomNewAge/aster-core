# Architecture

This directory contains ASTER-WAY Core architecture documentation and Architecture Decision Records (ADRs).

## Current decisions

- [ADR-0001: Organisation portal authentication boundary](adr-0001-organisation-portal-authentication-boundary.md)
- [ADR-0002: Online organisation portal hosting](adr-0002-online-organisation-portal-hosting.md)
- [ADR-0003: Repository module boundaries](adr-0003-repository-module-boundaries.md)
- [ADR-0004: Python-first toolchain](adr-0004-python-first-toolchain.md)
- [ADR-0005: Phase 1 non-breaking normalization](adr-0005-phase1-non-breaking-normalization.md)
- [ADR-0006: ASTER AI integration architecture](adr-0006-aster-ai-integration.md)
- [ADR-0007: FEP runtime and deployment boundary](adr-0007-fep-runtime-boundary.md)
- [ADR-0008: FEP 0.2 identity and provenance profile](adr-0008-fep-v0.2-identity-and-provenance.md) — proposed; requires review.
- [ADR-0009: Hybrid Federated Trust Architecture](adr-0009-hybrid-federated-trust-architecture.md) — proposed; ready for maintainer review.

## Architectural principles

ASTER-WAY Core follows these principles:

1. Protocol contracts and schemas remain language-independent.
2. Core libraries remain independent of applications, deployment providers, and commercial platforms.
3. Libraries, reference implementations, applications, and services have explicit boundaries.
4. Independent services are introduced only for actual independently deployable requirements.
5. Protocol versions, compatibility policies, ADRs, and contribution practices are documented.
6. Existing prototypes and their behavior are preserved while the foundation is normalized.
7. AI integrations are adapters over stable services, not dependencies of the core protocol.
8. Read-only access is the default; write capabilities require separate authorization and review.

Phase 1 intentionally keeps the existing `prototypes/` and `docs/schemas/` paths unchanged. Source extraction and schema relocation require separate compatibility planning.

## Security review

- [ASTER-CORE Threat Model 1.0](../security/aster-core-threat-model-1.0.md) — proposed design-stage threat model; not a production security certification.
- [ASTER-CORE Security Test Plan 1.0](../security/aster-core-security-test-plan-1.0.md) — proposed test specification; formal ST-01 to ST-24 register remains NOT RUN.\n- [FEP 0.2 Participant Trust Bootstrap 1.0](../security/fep-v0.2-participant-trust-bootstrap-1.0.md) — proposed out-of-band bootstrap model for the first isolated two-node demonstrator.
- [FEP 0.2 Two-Node Federation Demonstrator](../../tools/fep-v0.2-two-node/README.md) — synthetic integration exercise; not a live network deployment or production-readiness claim.\n- [FEP 0.2 Network Policy](../../tools/fep-v0.2-network-policy/README.md) — conservative IPv4/IPv6 address classification and pinned DNS lookup reference module; not a production SSRF certification.

- [FEP 0.2 Participant Lifecycle Reference Module](../../tools/fep-v0.2-participant-lifecycle/README.md) — deterministic state-transition evaluator; authorization and durable audit storage remain caller responsibilities.

- [FEP 0.2 Participant Registry Reference Module](../../tools/fep-v0.2-participant-registry/README.md) — immutable participant registry with a local durable file-store adapter, atomic snapshot replacement, checksum validation, exclusive single-host writer lock, and optimistic revision checks; distributed persistence remains out of scope.

- [FEP 0.2 Local Governance Reference Module](../../tools/fep-v0.2-governance/README.md) — participant-local roles, approval quorum, and governance decision evaluator; approval authentication remains an external responsibility.

- [FEP 0.2 Audit and Transparency Reference Module](../../tools/fep-v0.2-audit-transparency/README.md) — SHA-256 hash-chained audit events, deterministic checkpoint descriptors, and a local durable append-only JSONL adapter with fsynced writes and integrity verification; distributed storage and external witnessing remain out of scope.

- [FEP 0.2 Transactional Federation Core](../../tools/fep-v0.2-transactional-core/README.md) — WAL-first lifecycle transactions, crash recovery, and a cross-check engine for WAL / Registry / Audit consistency with fail-closed divergence handling and missing-projection restoration; single-host reference implementation.

- [FEP 0.2 Independent Witness Network Reference Module](../../tools/fep-v0.2-witness-network/README.md) — Ed25519-signed checkpoint observations and conflict detection against locally trusted witness keys.

- [FEP 0.2 Federation Interoperability Scenario](../../tools/fep-v0.2-federation-interoperability/README.md) — synthetic three-participant / three-witness checkpoint agreement and conflict detection.
