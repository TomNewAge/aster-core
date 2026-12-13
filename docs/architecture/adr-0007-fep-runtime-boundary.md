# ADR-0007: FEP runtime and deployment boundary

- Status: Proposed
- Date: 2026-12-13
- Decision owners: ASTER-WAY maintainers
- Scope: FEP read API deployment on ASTER-CORE

## Context

ASTER-CORE now has a minimal Node.js HTTP service under `services/aster-core-api`. It provides health and service-status endpoints only.

The repository also contains a Python FEP 0.1 reference implementation under `prototypes/fep-reference/`. It supports discovery, public record listing, record retrieval, pagination, conditional requests, and an optional publisher extension. Its own documentation explicitly classifies it as experimental and not production-ready. It lacks several production controls, including rate limiting, production-grade audit logging, verified participant identity, and restricted-record authorization.

The Node.js service and Python reference server therefore have different responsibilities and readiness levels. The current Hostinger runtime/process model must be confirmed before selecting a deployment topology.

## Decision

Keep the minimal Node.js API and the Python FEP reference implementation as separate components until a production FEP service design is approved.

1. The Node.js service remains the stable application entry point for health, service status, and future routing/adapter responsibilities.
2. The Python FEP reference implementation remains a development and interoperability reference. Do not expose it directly to the public internet as a production service.
3. Do not embed the Python server as a child process inside the Node.js web process.
4. A future FEP read service may be deployed as an independently managed process or service behind HTTPS, provided the hosting platform supports its runtime, persistent process lifecycle, storage, restart behavior, and network routing.
5. If the hosting platform cannot support that topology reliably, choose a separately managed FEP runtime rather than weakening process isolation or persistence guarantees.
6. The first public FEP deployment must expose only the read-and-discovery profile: discovery, public collection listing, and retrieval of public or unlisted records by known key.
7. Do not expose the prototype's optional publisher routes in the first deployment. Do not expose restricted records.
8. Keep FEP protocol semantics and schemas vendor-neutral. MCP and website AI integrations remain adapters over approved read-only service contracts.

## Data and safeguarding boundary

- Collection listings must contain public records only.
- Unlisted records are not confidential; anyone with the key or URL may retrieve them. Do not place sensitive information in them.
- Restricted records must not be exposed by the unauthenticated FEP 0.1 profile.
- Public records must not contain children's names, direct contact details, precise home or school locations, identifiable images, or safeguarding material.
- Organisation-controlled contact channels only.
- Schema validation is structural validation; it does not prove identity, consent, truth, safeguarding suitability, or trust.
- Human review remains necessary before contact, commitments, transfers of resources, or work involving children.

## Deployment prerequisites

Before implementing or deploying the FEP service, confirm:

- whether Hostinger supports a separately managed Python 3.11+ application or persistent process alongside the Node.js app;
- whether the application can use durable writable storage for SQLite, including backup and restore;
- how HTTPS reverse proxying and route ownership work for `/.well-known/humanity-federation` and `/federation/v1/*`;
- whether process restarts, health checks, logs, and resource limits are configurable;
- whether a separate managed database is preferable to SQLite for the intended availability and backup requirements.

No production route should be enabled until these prerequisites and the FEP security controls are reviewed.

## Consequences

### Positive

- Preserves the working Node.js service and existing Python reference prototype.
- Avoids coupling two runtimes through fragile process management.
- Makes the production-readiness gap explicit.
- Keeps public read operations separate from publisher write operations.
- Creates a clear boundary for later MCP and website assistant adapters.

### Trade-offs

- A production FEP deployment requires an additional managed runtime or service.
- Hosting, persistence, backup, monitoring, and routing decisions must be made before public federation begins.
- The experimental reference implementation will need hardening and a separate production review.

## Acceptance criteria for the first FEP deployment

- Production deployment topology and persistent storage are documented.
- Discovery, listing, and retrieval endpoints pass the FEP interoperability test plan.
- Public, unlisted, and restricted visibility behavior is verified.
- Schema validation and response/request size limits are tested.
- Rate limiting, abuse monitoring, safe logging, backups, and restore procedures are in place.
- No publisher write routes or restricted-record access are exposed.
- A privacy and retention policy is published.
- Independent two-participant interoperability testing is completed before claiming federation conformance.
