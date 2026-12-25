# ADR-0009: Hybrid Federated Trust Architecture

- **Status:** Proposed — ready for maintainer approval
- **Date:** 2026-12-25
- **Decision owners:** ASTER-WAY maintainers
- **Scope:** ASTER-CORE federation, identity, security, data sovereignty and governance
- **Related decisions:** ADR-0003, ADR-0006, ADR-0007, ADR-0008
- **Related protocol:** Federated Exchange Protocol (FEP)

## 1. Context

ASTER-CORE aims to enable independent organisations to exchange information and cooperate while retaining control of their data, infrastructure, identities and local policies.

The current foundation includes a language-independent protocol and schema model, FEP 0.1.1 as the compatibility baseline, a proposed FEP 0.2 cryptographic provenance profile, and separate Node.js service and Python reference-implementation boundaries.

A centralised database or mandatory central trust authority would create unnecessary dependencies. A public blockchain would introduce complexity and privacy constraints not justified by current requirements.

## 2. Decision

Adopt a **Hybrid Federated Trust Architecture (HFTA)**.

Each participant operates or designates an independently controlled data node. Participants exchange approved information through open, versioned protocols and independently verify cryptographic provenance.

ASTER-CORE provides shared protocol definitions and interoperable verification mechanisms. It does not require a central database, global identity provider or blockchain.

The architecture separates five logical responsibilities:

1. Independent data ownership and storage.
2. Cryptographic identity and provenance.
3. Authentication and authorisation.
4. Federated discovery and information exchange.
5. Transparency and governance.

These are logical layers, not a requirement for five separately deployed services.

## 3. Architectural principles

### 3.1 Data sovereignty

- Each participant retains operational control of its own data.
- Participants decide what they publish and under which visibility category.
- Federation does not imply unrestricted access.
- The read-only FEP interface cannot modify another participant's source records.
- Withdrawal from federation does not transfer ownership of local data.

### 3.2 No mandatory central authority

The federation MUST NOT depend on one central organisation, database or service for ordinary discovery, retrieval and verification. Optional directories and registries MAY exist, but their role, dependencies and failure modes MUST be explicit.

### 3.3 Verifiable provenance

The initial proposed cryptographic profile uses Ed25519, JOSE EdDSA/JWS, RFC 8785 JSON Canonicalization Scheme and SHA-256 record digests.

Cryptographic verification MUST remain distinct from legal identity, institutional recognition, publisher authority, factual accuracy, consent and trustworthiness.

### 3.4 Least privilege

Access is granted only for explicitly defined resources and purposes. Public access does not imply private access. Read, publish, administer and delegate permissions are separate capabilities.

### 3.5 Vendor neutrality

Protocol contracts, schemas and cryptographic semantics remain independent of programming languages, databases, hosting providers, AI vendors and commercial platforms.

## 4. Five logical layers

### Layer 1 — Independent Data Nodes

Each participant controls its own storage, publication, local access policies, backups and recovery. Implementations may use different languages, databases and hosting environments.

### Layer 2 — Cryptographic Identity and Provenance

Responsibilities include participant identifiers, public-key discovery, digital signatures, record-integrity verification, key rotation and explicit revocation.

A valid signature proves control of a signing key for the signed content under the verification profile. It does not by itself prove legal identity, organisational legitimacy or authority to act for a publisher.

### Layer 3 — Trust and Authorization

This layer separates technical identity, institutional verification and resource access.

The selected institutional-recognition approach is **hybrid**:
- Participants may publish self-asserted cryptographic identities.
- Independent institutional verification may be used where the use case or risk requires it.
- Verification evidence, verifier, scope, date and limitations must be represented explicitly.
- No single verifier is mandatory for every participant or every interaction.

No global trust score is required or implied. A participant's technical identity, institutional verification and operational history remain distinct facts.

### Layer 4 — Federated Exchange Protocol

FEP provides discovery, public record listing, retrieval, proof discovery and verification, version compatibility, pagination and error handling.

FEP remains independent of application-specific workflows. FEP 0.1.1 compatibility MUST be preserved. FEP 0.2 remains an opt-in, versioned profile until separately reviewed and approved.

### Layer 5 — Transparency and Governance

The proposed transparency approach is **multiple independent observers**.

A future append-only transparency log may use Merkle trees and inclusion proofs. Multiple independently operated observers should retain and compare signed checkpoints or tree heads. The system must define consistency checking, split-view detection, observer independence, recovery and key management.

No single observer is a mandatory global authority. Transparency infrastructure is a future capability, not a prerequisite for the initial federation. Log contents MUST NOT expose private information.

## 5. Restricted data decision

Restricted-record access is **deferred to a later phase**.

The initial FEP profiles remain read-only and do not expose restricted records through unauthenticated endpoints. Unlisted records are not confidential and MUST NOT contain sensitive information.

Before restricted data is implemented, a separate authorization profile and ADR MUST specify:
- participant and user authentication;
- resource- and action-level authorization;
- delegation and permission expiry;
- revocation and cache invalidation;
- secure transport and, where required, end-to-end encryption;
- audit events, data minimisation and retention;
- threat model, privacy review and conformance tests.

No restricted-record implementation or deployment is authorised by this ADR.

## 6. Security architecture

### 6.1 Cryptographic controls

- Use maintained cryptographic libraries; do not implement primitives.
- Apply explicit algorithm allowlists and reject malformed or unsupported proofs.
- Reject duplicate JSON object members before canonicalization.
- Validate digest and all signed identity, record and revision bindings.
- Keep private signing keys out of repositories, prompts and application code.
- Define key rotation, revocation, cache freshness and compromise response.
- Fail closed when required verification cannot be completed.

### 6.2 Network and service controls

Production services require HTTPS, input validation, request and response size limits, rate limiting, abuse controls, SSRF protections, safe logging, secret management, monitoring and documented recovery procedures.

### 6.3 Compromise containment

A compromised participant MUST NOT automatically compromise other participants. Each participant remains responsible for its keys, infrastructure, credentials, backups and incident response. Shared dependencies and common-mode failure risks must be documented.

### 6.4 Security limitations

The architecture cannot eliminate compromised keys, malicious participants, software vulnerabilities, hosting-provider compromise, social engineering, supply-chain attacks or false information. It aims to reduce dependencies and limit the scope and consequences of compromise.

## 7. Privacy and safeguarding

Visibility categories are:

- **PUBLIC:** explicitly approved for public federation.
- **RESTRICTED:** not exposed by the initial unauthenticated profiles; future access requires a separately approved authorization design.
- **PRIVATE:** remains within the participant's controlled infrastructure and is not exposed through public federation.

Public federation MUST NOT contain children's identifying information, direct contact details, precise locations, identifiable photographs, consent records or safeguarding material. Unlisted records MUST NOT be treated as confidential.

Human review remains required for activities involving children, personal commitments and resource transfers.

## 8. Governance

**ASTER-WAY retains initial governance of the ASTER-CORE protocol.**

This initial stewardship includes maintaining the specifications, coordinating proposals, publishing releases and managing the documented change process. It does not grant ASTER-WAY ownership or control of participant data, participant signing keys or independently operated infrastructure.

Protocol changes follow:
1. Public proposal.
2. Technical discussion.
3. Security and compatibility review.
4. Independent implementation feedback where available.
5. Maintainer decision by ASTER-WAY.
6. Versioned publication and changelog.

Governance decisions, conflicts of interest and material security changes SHOULD be documented. A future transition to broader open governance may be considered through a separate ADR; it is not assumed by this decision.

Roles for protocol stewardship, infrastructure operations, institutional verification, data ownership and security review SHOULD remain distinct.

## 9. Technology and deployment boundaries

- Node.js remains the existing production service foundation.
- Python FEP reference implementations remain independently managed.
- Protocol definitions remain language-neutral.
- GitHub remains the source of truth for source code, specifications, schemas and tests.
- AI integrations remain adapters over stable service contracts.
- Hosting providers do not determine protocol semantics.
- No blockchain, token, cryptocurrency or global consensus network is required for the initial architecture.

Production deployment requires prior confirmation of runtime lifecycle, durable storage, backup and restore, HTTPS routing, monitoring, resource limits, secret management and incident recovery. The current hosting environment MUST NOT be assumed to support every proposed service.

## 10. Implementation phases

### Phase 0 — Architecture approval
Review this ADR, resolve blocking questions, approve security and data boundaries, and document the initial threat model.

### Phase 1 — Cryptographic provenance
Complete the FEP 0.2 review; validate Ed25519/JWS/JCS interoperability, key publication and lifecycle; publish deterministic positive and negative test vectors.

### Phase 2 — Independent federation
Test two independently administered nodes, including discovery, public retrieval, independent signature verification, tampering, unavailable participants and revoked keys.

### Phase 3 — Authorization design
Prepare a separate authorization ADR and profile before implementing restricted records.

### Phase 4 — Transparency
Evaluate and prototype multiple independent observers, append-only logs, Merkle proofs and consistency checking.

### Phase 5 — Ecosystem integration
Integrate approved ASTER-WAY applications and additional participants after conformance, privacy and security acceptance.

Each phase requires explicit acceptance before progression.

## 11. Approval criteria

ADR-0009 may be approved when all of the following are satisfied:

1. The five logical layers and their boundaries are clear.
2. Participant data sovereignty and autonomy are explicit.
3. Cryptographic provenance is separated from institutional identity and authorization.
4. The hybrid institutional-recognition approach is documented with evidence and limitations.
5. Restricted-record implementation is explicitly deferred and gated by a separate authorization ADR.
6. The multi-observer transparency direction and its limitations are documented.
7. ASTER-WAY's initial protocol stewardship and change process are explicit.
8. FEP 0.1.1 compatibility and the proposed status of FEP 0.2 are preserved.
9. Public, restricted and private data boundaries and safeguarding constraints are documented.
10. Deployment constraints, compromise containment and operational responsibilities are acknowledged.
11. Blocking security and governance questions are resolved or assigned to a later ADR with no premature implementation.
12. Maintainers record approval in the repository.

Approval of this ADR is architectural approval only. It does not certify implementation security, authorize production deployment or approve restricted-data processing. Those require separate implementation, testing and security acceptance.

## 12. Consequences

### Positive
- Reduces dependence on a single central operator.
- Preserves participant data sovereignty.
- Enables independently verifiable record provenance.
- Supports interoperable applications and heterogeneous nodes.
- Establishes a clear initial governance owner.
- Avoids premature blockchain complexity.

### Trade-offs
- Independent nodes increase operational complexity.
- Federation requires compatibility testing and maintenance.
- Key lifecycle management creates additional responsibilities.
- Institutional verification requires evidence and accountable verifiers.
- Restricted access requires a future, separately reviewed design.
- Multi-observer transparency requires coordination and operational cost.

## 13. Open questions for later decisions

1. Which evidence types and assurance levels should institutional verifiers support?
2. Should institutional credentials adopt W3C Verifiable Credentials?
3. What precise authorization profile should govern restricted records?
4. What observer independence and quorum or consistency rules should a transparency log require?
5. What operational requirements qualify a node for production federation?
6. How should participant withdrawal and long-term verification of historical records work?
7. Under what conditions should protocol governance broaden beyond ASTER-WAY?

## 14. Final principle

ASTER-CORE is an open, federated infrastructure for verifiable cooperation.

It does not seek to centralize trust, ownership or authority. It enables independent organisations to preserve autonomy while exchanging information through transparent, interoperable and verifiable mechanisms.

**No single point of control.  
No single point of trust.  
No single point of failure.**

---

**Status: PROPOSED — READY FOR MAINTAINER REVIEW. NOT YET APPROVED FOR IMPLEMENTATION OR PRODUCTION DEPLOYMENT.**
