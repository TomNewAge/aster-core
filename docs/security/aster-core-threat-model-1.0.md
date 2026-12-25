# ASTER-CORE Threat Model 1.0

- **Status:** Proposed — baseline for review
- **Date:** 2026-12-25
- **Applies to:** FEP 0.1.1 compatibility baseline, proposed FEP 0.2 provenance profile, Hybrid Federated Trust Architecture (ADR-0009)
- **Related decisions:** ADR-0007, ADR-0008, ADR-0009
- **Decision owners:** ASTER-WAY maintainers
- **Security posture:** Design-stage threat model; not a security certification or production-readiness approval

## 1. Purpose and scope

This document identifies principal assets, trust boundaries, threat actors, abuse cases, controls and residual risks for the initial ASTER-CORE federation architecture. It is a design baseline for review and test planning. It does not claim that controls are implemented or that a deployment is secure.

In scope: independently operated participant nodes; FEP discovery, public listing and retrieval; proposed FEP 0.2 Ed25519/JWS provenance; key publication, rotation and revocation; institutional-verification claims; future transparency observers; governance and software supply chain; privacy and safeguarding; availability and recovery.

Out of scope: Restricted-record authorization; end-to-end encryption for restricted exchanges; standardized write APIs; global trust scores; mandatory global identity provider, blockchain or consensus; assurance that published information is factually true.

## 2. System and trust boundaries

The architecture has five logical layers, not necessarily five separate services:
1. Independent data nodes and participant-controlled storage.
2. Cryptographic identity and provenance.
3. Trust and authorization, keeping technical identity, institutional verification and resource permissions distinct.
4. FEP discovery, public listing, retrieval, proof retrieval and verification.
5. Transparency and governance, including future independent observers and protocol stewardship.

Trust boundaries:
- TB-1 Participant: each node versus every other participant.
- TB-2 Network: clients, nodes, discovery/key endpoints and public internet.
- TB-3 Cryptographic: signed claims, records, published keys and verifier bootstrap.
- TB-4 Institutional evidence: self-asserted identity versus claims independently verified by an identified verifier.
- TB-5 Observer: participant/log operator versus independent transparency observers.
- TB-6 Software/release: source, dependencies, build workflows, maintainers and deployed artifacts.
- TB-7 Data classification: PUBLIC, RESTRICTED and PRIVATE.

A node is not trusted merely because it is reachable, signs a record or appears in a directory.

## 3. Assets

| Asset | Security property | Primary concern |
|---|---|---|
| Private signing keys | Confidentiality, integrity | Theft or misuse |
| Public keys and metadata | Integrity, authenticity, freshness | Key substitution or stale state |
| Records and revisions | Integrity, provenance | Tampering, replay, equivocation |
| Participant identifiers | Correct binding | Impersonation or identity confusion |
| Institutional evidence | Integrity, provenance, scope | Fabricated or overstated claims |
| Local participant data | Confidentiality, integrity, availability | Disclosure, corruption, loss |
| Public API and discovery | Availability, integrity | Abuse or manipulation |
| Transparency checkpoints | Integrity, consistency, availability | Split views or observer compromise |
| Specifications and releases | Integrity, authenticity | Malicious change or supply-chain compromise |
| Logs and telemetry | Confidentiality, integrity | Sensitive data leakage |
| Children's information | Strict confidentiality and purpose limitation | Identification, contact, location or image exposure |

## 4. Threat actors

- Unauthenticated internet attacker sending requests and attempting abuse.
- Malicious participant controlling a legitimate node.
- Attacker controlling a participant node, credential or signing key.
- Network attacker observing, delaying, replaying or altering traffic where transport protections fail.
- Compromised hosting or infrastructure provider.
- Malicious or compromised dependency/build actor.
- Misleading institutional verifier issuing inaccurate or expired claims.
- Compromised or colluding transparency observers.
- Privileged maintainer or governance insider.
- Careless legitimate user or operator disclosing information or mishandling keys.

Assume attackers may automate requests, exploit implementation defects, control one participant or compromise credentials. Do not assume all participants, observers or providers are honest or continuously available.

## 5. Threat register

Risk ratings are qualitative design-stage estimates. High indicates potential to undermine a core security or safeguarding objective. Ratings must be revisited after implementation evidence and deployment context are known.

| ID | Threat scenario | Impact | Initial risk | Required treatment |
|---|---|---|---|---|
| T-01 | Private signing key stolen or exposed in source, logs, backups or runtime | Attacker signs as key holder | High | Secret isolation; no keys in Git; least privilege; rotation/revocation runbook; incident drills |
| T-02 | Discovery or key endpoint compromised and serves attacker key | Verifiers accept substituted key | High | HTTPS; participant/key binding; controlled bootstrap; bounded cache; alert on key changes |
| T-03 | Signed record modified after signing | Integrity failure | High | Verify canonical record digest; bind record ID, revision, publisher and participant claims; fail closed |
| T-04 | Old signed record replayed as current | Stale information presented as current | Medium | Revision binding; freshness policy; show revision/status; replay tests |
| T-05 | Signer claims publisher identity without authority | False attribution despite valid signature | High | Keep participant and publisher claims separate; require separately defined evidence/authorization for delegation |
| T-06 | Self-asserted identity presented as institutionally verified | Users over-trust an entity | High | Show verification state, verifier, evidence type, scope, date and expiry |
| T-07 | Legitimate participant publishes false or harmful information | Harmful decisions or reputational damage | High | State that provenance is not truth; source attribution; human review; correction/reporting process |
| T-08 | Public/unlisted record contains children's identifying data, images, consent or safeguarding details | Serious privacy and safeguarding harm | High | Data minimisation; publication review; safeguarding gate; takedown and incident procedure |
| T-09 | Unlisted record treated as confidential | Unintended disclosure | High | State unlisted is non-confidential; prohibit sensitive content; never call obscurity access control |
| T-10 | Public endpoint abused by scraping, high volume or oversized payloads | Degradation, cost or outage | Medium | Rate limits; payload limits; pagination bounds; timeouts; monitoring |
| T-11 | SSRF or unsafe URL fetching reaches internal services | Internal data/service compromise | High | URL/scheme allowlists; block private, loopback, link-local and metadata ranges; egress restrictions |
| T-12 | Duplicate JSON members or inconsistent canonicalization causes signature confusion | Different implementations verify different content | High | Reject duplicate members; RFC 8785 conformance; strict parsing; cross-language vectors |
| T-13 | Algorithm confusion or malformed JWS accepted | Forged or misinterpreted proof | High | Ed25519/EdDSA allowlist; validate headers/key type; reject unsupported algorithms; maintained library |
| T-14 | Cached JWKS delays key revocation | Compromised key remains accepted | High | Bounded cache; explicit revocation; invalidation; documented propagation limits |
| T-15 | Node or hosting provider compromised | Data, keys or service affected | High | Secret isolation; least privilege; patching; backup/restore; monitoring; incident response |
| T-16 | Local storage lost or not durable | Records or state unavailable | Medium | Confirm runtime persistence; backup/restore; integrity checks; define recovery objectives |
| T-17 | Observer or colluding observers present inconsistent transparency views | Omission or split-view attacks | High | Independent observers; signed checkpoints; cross-observer comparison; consistency proofs |
| T-18 | Transparency log exposes private metadata or payload | Persistent privacy leakage | High | Log minimal commitments/metadata; no private payloads; privacy review and retention policy |
| T-19 | Dependency, CI workflow or release artifact compromised | Widespread software compromise | High | Dependency review/pinning; CI least privilege; protected releases; artifact provenance; vulnerability response |
| T-20 | Protocol change bypasses security or compatibility review | Ecosystem-wide regression | High | Public proposal; security/compatibility review; versioning; changelog; accountable maintainers |
| T-21 | One participant compromise propagates through shared credentials or excessive trust | Cross-participant compromise | High | Per-participant keys; scoped permissions; isolation; no transitive trust by default |
| T-22 | Logs capture tokens, personal data or private URLs | Secondary disclosure | Medium | Safe structured logging; redaction; retention/access controls; test log output |
| T-23 | Directory, key endpoint or observer outage blocks verification | Reduced availability or unknown verification state | Medium | Multiple sources where appropriate; bounded retries; explicit unavailable state; never silently accept |
| T-24 | Valid signature mistaken for truth, consent, legal identity or safeguarding approval | Harmful decisions | High | Clear verification semantics; training; explicit limitations; human review; no automatic consequential action |

## 6. Core security requirements

### 6.1 Cryptographic verification

A conforming FEP 0.2 verifier should accept only supported algorithms/key types; reject malformed JWS, invalid encodings and unsupported critical headers; reject duplicate JSON members before canonicalization; canonicalize the complete record using RFC 8785 before SHA-256; verify digest and signed bindings; bind signing participant to discovery identity; keep publisher claim separate; distinguish invalid, unavailable, unknown-key, revoked-key and unsupported-proof outcomes; and fail closed when required verification cannot complete.

A valid proof establishes that a particular key signed particular claims and content under the defined profile. It does not establish truth, consent, legal identity, publisher authority or institutional legitimacy.

### 6.2 Key lifecycle

Before production use, define and test secure generation/storage, key identifiers and participant binding, rotation and overlap, revocation semantics, cache freshness/invalidation, compromise notification/response, historical verification after rotation/revocation, and recovery when the key endpoint is unavailable. Do not promise instantaneous global revocation.

### 6.3 Node isolation and service operation

No participant may modify another participant's source records through the initial read-only interface. Do not share signing keys. Keep the Python reference implementation separate from the Node.js production service, consistent with ADR-0007. Do not expose prototype publisher routes as production write APIs. Confirm runtime lifecycle, durable storage, HTTPS routing, backups, restore, monitoring and resource limits before deployment. Apply request limits, timeouts, rate limiting, safe errors and SSRF protections.

### 6.4 Privacy and safeguarding

PUBLIC means explicitly approved for public federation. RESTRICTED remains unavailable through unauthenticated initial profiles; this threat model does not define access control. PRIVATE remains within participant-controlled infrastructure. Unlisted is not confidential. Never publish children's names, direct contact details, precise locations, identifiable photographs, consent records or safeguarding material through public federation. Human review remains mandatory for child-related work, contact, commitments and resource transfers.

### 6.5 Governance and supply chain

Protocol changes require documented proposals and compatibility/security review. Releases should identify source revision and release notes. CI permissions and secrets should be limited to workflow needs. Dependencies should be reviewed and updated through a documented process. Publish a private security-reporting path and triage process. No single participant or observer should become an implicit global trust authority.

## 7. Security verification and acceptance tests

Record test results with software version, environment, expected result and actual result.

### Cryptographic and parsing

1. Valid deterministic FEP 0.2 proof verifies across at least two independent implementations.
2. One-byte record modification causes verification failure.
3. Wrong record ID, revision, publisher ID or participant ID causes failure.
4. Unsupported algorithm, wrong key type, malformed JWS and invalid encoding are rejected.
5. Duplicate JSON object members are rejected.
6. Canonicalization vectors produce identical bytes and digests across implementations.
7. Unknown, unavailable and revoked keys produce distinct non-success outcomes.
8. Key rotation and cache expiry behave as documented.
9. Replay of an older revision is detected or clearly surfaced as stale.

### Federation and isolation

10. Two independently administered nodes discover and retrieve approved public records.
11. One node outage does not corrupt another node's local records.
12. A node cannot use the initial read-only interface to mutate another node's records.
13. Oversized requests, pagination abuse and rate-limit violations are safely handled.
14. SSRF attempts against loopback, private, link-local and cloud metadata addresses are blocked.
15. Errors and logs do not reveal secrets or sensitive payloads.

### Privacy and governance

16. Unlisted records are documented and treated as non-confidential.
17. Publication checks prevent known prohibited child-identifying and safeguarding fields from entering public records.
18. Transparency test data contains no private payloads or direct personal identifiers.
19. Observer disagreement is detected or surfaced as unresolved verification.
20. A protocol change and release can be traced to a reviewed proposal and identified source revision.

## 8. Residual risks and non-guarantees

Even after controls are implemented, a compromised key can produce valid signatures until contained and revoked; a legitimate participant can publish false information; institutional verification can be inaccurate or outdated; hosting and supply-chain compromise remain possible; partitions and observer collusion can limit transparency; cached keys can delay revocation; cryptography cannot prove consent, truth, legal authority or safeguarding suitability; and federation alone cannot guarantee availability. These limitations must be reflected in documentation and user-facing verification states.

## 9. Open decisions and gates

| Question | Required follow-up | Gate |
|---|---|---|
| How are participant keys initially anchored? | Define bootstrap and independent verification options | Before FEP 0.2 production |
| What constitutes institutional verification? | Define evidence, verifier, scope, expiry and challenge process | Before displaying verified status |
| What is revocation propagation objective? | Define cache bounds, emergency invalidation and historical verification | Before key lifecycle approval |
| What observer independence is sufficient? | Define operator diversity, checkpoint exchange and split-view response | Before transparency deployment |
| What are production node requirements? | Define runtime, persistence, backups, monitoring and incident ownership | Before public deployment |
| What is the private security-reporting path? | Publish contact and response expectations | Before external production participation |
| How are child-related publication decisions reviewed? | Define accountable human review and removal/incident process | Before child-related integration |
| How will restricted access work? | Create separate authorization ADR and threat-model extension | Before any restricted implementation |

## 10. Approval and change control

This threat model is a proposed baseline. Maintainers should review threats, ratings, controls and tests alongside ADR-0009. Approval does not approve production deployment, restricted access, a write API or a particular implementation. Revisit the model when FEP 0.2 approaches production, a new participant/trust provider is introduced, restricted access is proposed, transparency observers are deployed, a material incident occurs or a new hosting/runtime topology is adopted.

## 11. Security principle

**Verify what is signed.**  
**Show what is known.**  
**Do not claim what is not proven.**  
**Contain compromise.**  
**Protect people before data exchange.**