# ADR-0002: Online Organisation Portal Hosting Strategy

**Status:** Proposed — hosting path selected for MVP  
**Date:** 2026-12-02  
**Scope:** First online Organisation Portal demonstrator

## Decision

The first Organisation Portal will be an online, invitation-only web application at the proposed address `portal.aster-way.org`.

**Use the existing Hostinger Business Web Hosting plan for the MVP. Do not purchase or provision a VPS at this stage.**

The account audit supplied on 2026-12-02 reports that the current Business Web Hosting plan supports Node.js Web Apps and Next.js, GitHub deployment, environment variables, MySQL databases, SSL and scheduled Cron Jobs. Reported plan resources are 50 GB storage, 2 CPU cores and 3 GB RAM, with up to 50 sites, 50 Node.js applications and 150 databases.

These are account-audit findings supplied by the account holder; resource consumption and actual available headroom were not returned by the audit and must be checked in hPanel before production deployment.

## Initial MVP architecture

- **Web application:** Next.js, using server-side routes for trusted operations.
- **Backend:** Node.js API routes within the application for the initial MVP.
- **Database:** Hostinger MySQL. Use a single database with organisation-scoped records and strict server-side authorisation. Do not create one database per organisation for the pilot.
- **Authentication:** invitation-only accounts with server-managed sessions; no public self-registration.
- **Sessions:** persist session state in MySQL or another durable store; do not rely only on process memory.
- **Secrets:** publisher credentials, database credentials and session secrets remain server-side in environment variables; never commit them to Git.
- **Domain:** `portal.aster-way.org`, subject to adding only the required subdomain DNS record.
- **Transport:** HTTPS only.
- **Deployment:** GitHub integration from a dedicated portal branch/repository. Keep staging and production separated, including separate databases and secrets.

## Hosting constraints to design around

The account audit reports the following Business Web Hosting limitations:

- No Docker or local Redis service.
- No persistent always-running background workers or infinite loops.
- No custom listening ports or inbound WebSockets.
- Request execution limit of approximately 120 seconds.
- Scheduled Node.js tasks must finish within the documented Cron Job execution limit (reported as up to approximately 30 minutes).
- Python is not suitable as a permanently running application service on this plan.
- Local PostgreSQL is not confirmed as a supported service.

Therefore, the MVP must use short request/response operations and scheduled jobs for bounded background work. Long-running jobs, queues, persistent workers and real-time WebSocket features are out of scope.

## Relationship to the Python reference implementation

The current Python FEP and Publisher API remain experimental reference implementations. They are not assumed to be publicly deployed as part of the first portal release, because the current hosting plan is not a suitable target for a permanently running Python service.

The portal must use a server-side adapter boundary for record operations. This allows the first demonstrator to use a safe internal application service and later connect to a separately deployed FEP/Publisher service without exposing credentials or coupling browser code to the protocol implementation.

Do not expose the current development server directly to the public internet.

## Pilot access and safeguards

- Invitation-only access; no public registration.
- Start with Kids & Sparks as the pilot organisation, using synthetic or carefully reviewed test records.
- Separate organisation identity from individual user identity.
- Enforce organisation-level authorisation on the server for every read and write.
- No child personal data or identifiable images in the initial pilot.
- Clearly label public, unlisted and restricted visibility; unlisted is not confidential.
- Record publication, modification and withdrawal events.
- Use daily hosting backups as one layer only; add database exports outside the hosting account and test restoration before operational use.
- Preserve the existing ASTER-WAY website and mail DNS records. Add only the portal subdomain record after Hostinger provides the exact target.

## Deployment gates

Do not deploy until all of the following are confirmed:

1. The exact Node.js/Next.js application settings and resource limits are verified in hPanel.
2. The current plan's storage, CPU and database headroom are checked.
3. A dedicated portal subdomain can be assigned without disturbing the root domain, www or mail-related DNS records.
4. Production and staging databases and secrets are separated.
5. Authentication, session security, CSRF protection and organisation-scoped authorisation tests pass.
6. HTTPS is active and security headers are configured.
7. Backups, an off-account database export and a tested restore procedure are in place.
8. A rollback procedure and a basic operational contact are documented.

## Deferred infrastructure upgrade

A VPS is not required for the MVP. Reassess a VPS or another managed infrastructure option only when demonstrated requirements exceed the Business Web Hosting constraints—for example:

- PostgreSQL must run locally.
- Persistent workers, Redis, Docker or message queues are required.
- Long-running or compute-intensive jobs become necessary.
- WebSockets or other persistent connections are required.
- Measured CPU, memory, storage or concurrency limits are reached.

If that point arrives, KVM 2 is a candidate for evaluation, not an automatic purchase decision. It offers more control but is self-managed: operating-system updates, hardening, monitoring, backups and incident response remain operational responsibilities.

## Open questions

- Which initial Kids & Sparks operators should receive invitations?
- Which data region and retention policy best fit the first pilot participants and applicable privacy requirements?
- What are the actual current storage, database and resource consumption figures in hPanel?
- What exact DNS target does Hostinger provide for the deployed Node.js Web App?

## Rationale

The account already includes enough documented capability to validate the portal without new infrastructure expenditure. Next.js and MySQL provide a practical MVP path, while an adapter boundary preserves the option to move protocol services to a VPS or managed platform later.

This is a hosting and architecture decision for a limited MVP, not a claim that the portal is deployed, production-ready or capable of handling unrestricted global scale.
