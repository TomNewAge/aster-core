# Phase 2 — Independent Participant Validation

**Status:** Preparation plan  
**Baseline:** FEP 0.1.1 merged into `foundation/open-source-v1`  
**Purpose:** Validate exchange between two independently hosted ASTER-CORE participants.  
**Non-goal:** This plan does not certify production readiness or establish participant identity or trust.

## 1. Why this phase is different

The existing `prototypes/fep-reference/demo.py` starts two server processes with separate SQLite databases, but both processes run on one machine and communicate over loopback HTTP. It is a useful protocol integration test, not evidence of interoperability across independently operated hosts or networks.

Phase 2 must preserve that distinction and collect evidence from two separately administered environments.

## 2. Target topology

- **Participant A:** independently provisioned host or isolated cloud instance, its own FEP server, SQLite database, operator-controlled publisher token, DNS name and HTTPS endpoint.
- **Participant B:** a different host or independently administered cloud instance, with its own server, database, token, DNS name and HTTPS endpoint.
- **Network:** A and B communicate only through their published HTTPS read/discovery endpoints. No shared filesystem, database, credentials, private network dependency or central record store.
- **Operator access:** each participant manages only its own publisher API and records.
- **Test data:** synthetic records only. No personal data, children's information, identifiable images, safeguarding information or precise locations.

A pair of containers on one host may be used for repeatable CI smoke testing, but must not be labelled an independent-host test.

## 3. Minimum acceptance scenarios

1. **Independent startup:** both participants start from separate deployments and report their own discovery documents.
2. **Mutual discovery:** A retrieves B's discovery document and record collection; B does the same for A.
3. **Cross-origin retrieval:** each participant retrieves and validates a public record from the other over HTTPS.
4. **Isolation:** stop A and verify B's local database and publisher API remain available; repeat in the opposite direction.
5. **Publisher ownership:** A's credentials cannot create, update or withdraw records on B; repeat for B.
6. **Conditional retrieval:** unchanged records return HTTP 304 when the other participant supplies the current ETag.
7. **Updates and withdrawal:** revision changes are observed by the other participant; withdrawn records are not represented as active.
8. **No central dependency:** both participants continue to serve their own records when the other participant is offline.
9. **Operational boundaries:** document TLS termination, request/response limits, rate limiting, abuse monitoring, logs, backup/restore and retention responsibilities.

## 4. Security and safeguarding gates

Before exposing either instance beyond a controlled test network:

- Use HTTPS with valid certificates and explicit trusted-proxy configuration.
- Keep publisher tokens separate, randomly generated, at least 32 characters, and outside source control.
- Restrict publisher endpoints and database/host access; do not expose development servers directly to the public internet.
- Add edge rate limits, abuse monitoring and structured operational logs.
- Apply outbound-fetch protections if a consumer component is introduced, including redirect and DNS-rebinding controls.
- Use synthetic, public-safe records only. Schema validation is not identity verification, factual verification, consent or safeguarding approval.
- Require human review before contact, commitments or resource transfers.

## 5. Evidence required for a pass

Record, for each participant:

- operator and hosting boundary (without publishing secrets);
- deployment version and commit SHA;
- HTTPS discovery URL and certificate validation result;
- separate database/volume identifier;
- timestamped request/response outcomes for each acceptance scenario;
- sanitized logs and test record identifiers;
- failure/recovery observations;
- known limitations and unresolved security findings.

A pass requires both operators to confirm the isolation and exchange results. A local two-process demo or a same-host container test alone is insufficient.

## 6. Exit criteria and next decision

Phase 2 is complete only when all minimum scenarios pass on two independently administered hosts, evidence is reviewed, and no unresolved critical/high-severity issue remains in the test scope.

After that review, decide whether to:
- keep FEP as an experimental reference profile and publish the interoperability report; or
- define a separately scoped deployment-hardening phase.

**Current status:** the repository's automated tests and post-merge CI validate the reference implementation. No two-host deployment has yet been performed.
