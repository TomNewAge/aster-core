# ADR-0002: Online Organisation Portal Hosting Strategy

**Status:** Proposed  
**Date:** 2026-12-02  
**Scope:** First online Organisation Portal demonstrator

## Decision

The first Organisation Portal will be designed as an online, invitation-only web application, with a proposed address of `portal.aster-way.org`.

The preferred initial deployment target is Hostinger's managed Node.js Web App hosting, using a supported server-side framework such as Next.js. This is preferred over immediately operating a self-managed VPS, provided the existing Hostinger account includes a compatible Web or Cloud plan and the required application limits are sufficient.

Hostinger currently documents Node.js web applications and Next.js deployment on Web and Cloud hosting plans. Python application hosting (including Django and Flask) is documented as VPS-only. Therefore, the portal should not assume that the existing Python FEP reference server can be deployed directly on ordinary Web or Cloud hosting.

## Initial architecture

- **Web application:** Next.js with server-side routes and server-rendered pages where appropriate.
- **Authentication:** invitation-only accounts with server-managed sessions; no public self-registration in the pilot.
- **Database:** managed PostgreSQL service, with Supabase as a candidate, or a compatible managed database selected after checking the existing hosting/account options.
- **Secrets:** publisher credentials and database service credentials remain server-side, stored in deployment secrets/environment configuration.
- **Domain:** proposed subdomain `portal.aster-way.org`, subject to DNS and hosting checks.
- **Transport:** HTTPS only.
- **Deployment:** Git-based deployment from a dedicated ASTER-CORE portal branch or repository; production and test environments must be separated.

## Relationship to the Python reference implementation

The current Python FEP and Publisher API remain experimental reference implementations. They are not assumed to be publicly deployed as part of the first portal release.

The portal must use a server-side adapter boundary for record operations. This allows the first demonstrator to connect to a properly hosted Publisher API later without exposing credentials or coupling browser code to the protocol implementation.

Before connecting real organisations or real records, the integration must be tested end-to-end against a deployed API over HTTPS. Do not expose the current development server directly to the public internet.

## Pilot access and safeguards

- Invitation-only access; no public registration.
- Start with one pilot organisation and synthetic or carefully reviewed test records.
- Separate organisation identity from individual user identity.
- Enforce organisation-level permissions on the server for every read and write.
- No child personal data or identifiable images in the initial pilot.
- Clearly label public, unlisted and restricted visibility; unlisted is not confidential.
- Record publication, modification and withdrawal events.
- Back up the database and test restoration before any real operational use.

## Deployment gates

Do not deploy until all of the following are confirmed:

1. The user's current Hostinger plan supports a Node.js Web App and Next.js deployment.
2. A dedicated subdomain can be assigned without disturbing the existing ASTER-WAY website or email DNS records.
3. A managed database and backup strategy are selected.
4. Production secrets are configured outside source control.
5. Authentication, session security, CSRF protection and organisation-scoped authorisation tests pass.
6. HTTPS is active and security headers are configured.
7. A rollback procedure and a basic operational contact are documented.

## Open questions

- Which Hostinger plan and Web App hosting features are available in the existing account?
- Should the pilot database be hosted by Supabase or another managed PostgreSQL provider?
- Which initial organisation operators should receive invitations?
- Which hosting/data region best fits the first pilot participants and applicable privacy requirements?

## Rationale

A managed Node.js deployment offers a practical path to an online portal without immediately taking on the operational burden of a self-managed Python VPS. Keeping a server-side adapter boundary preserves compatibility with the existing FEP work and allows the deployment architecture to evolve as the federation matures.

This is a hosting and architecture proposal, not a claim that the portal is deployed or production-ready.
