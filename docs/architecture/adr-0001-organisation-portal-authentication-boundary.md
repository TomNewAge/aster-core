# ADR-0001: Organisation Portal Authentication Boundary

**Status:** Proposed  
**Date:** 2026-12-02  
**Scope:** ASTER-CORE Organisation Portal and Publisher API

## Context

ASTER-CORE currently provides an experimental Publisher API protected by one shared bearer token configured by the server operator. This is appropriate for controlled development and scripted demonstrations, but it is not a user-account system.

A browser-based Organisation Portal would create a serious credential-exposure risk if it embedded that shared token in JavaScript, HTML, browser storage, or client-side configuration. Any visitor able to inspect the browser could recover and reuse it.

The portal also needs to preserve the federated model: each organisation remains responsible for its own records and data, while the portal is only an interface to the organisation's own publishing service.

## Decision

The Organisation Portal MUST NOT call the current shared-token Publisher API directly from an untrusted browser.

The intended architecture is a **Backend-for-Frontend (BFF)**:

1. The browser communicates with the portal backend over HTTPS.
2. The portal backend authenticates the human user and establishes a secure session.
3. The backend stores or retrieves the organisation's publisher credential server-side.
4. The backend calls the local Publisher API; the bearer token never reaches the browser.
5. The backend enforces organisation-level authorisation on every operation.
6. The browser receives only the data and actions that the signed-in user is permitted to access.

For browser sessions, the intended cookie settings are HttpOnly, Secure, and an appropriate SameSite policy. State-changing requests must include CSRF protection. Session expiry, logout and revocation must be supported before public deployment.

## MVP scope

The first portal should remain deliberately small:

- Sign in and sign out through a server-managed session.
- View the organisation profile and participant identifier.
- List the organisation's published records.
- Create an initiative, need, offer or resource.
- Edit a record with revision-aware updates (If-Match).
- Withdraw a record with an explicit confirmation.
- Preview public visibility and safeguarding warnings before publication.
- Show clear validation and conflict messages.
- Provide a simple activity history for the current operator.

The first demonstrator should use synthetic records and a local development environment. It should not be presented as a production service.

## Authorisation model

The initial portal may support one organisation and one or a small number of named operator accounts, but it must not confuse possession of a shared API token with proof of a person's identity.

Before multiple organisations or real users are supported, define:

- User identity and account lifecycle.
- Organisation membership and invitation.
- Roles such as owner, publisher and viewer.
- Organisation-scoped authorisation checks.
- Credential rotation and revocation.
- Audit events for publication, edits and withdrawals.

A user must never be able to publish or modify records for another organisation merely by changing a client-side identifier.

## Safeguarding and privacy requirements

- Do not expose the publisher bearer token, session secret or other server credentials to the browser.
- Do not place secrets in source control, public configuration, URLs or client-side storage.
- Minimise personal data collected by the portal.
- Warn against publishing children's names, direct contact details, precise school or home locations, or identifiable images.
- Require a human review before publishing information that could expose a child or vulnerable person.
- Make visibility explicit; explain that unlisted records are not confidential.
- Treat withdrawal as a change of status, not guaranteed erasure from copies or federation caches.

## Out of scope for the first demonstrator

- Public self-service registration.
- Social login or a full OAuth 2.1 identity platform.
- Multi-tenant production hosting.
- Restricted-record federation.
- Payments, donations or resource transfers.
- Automated decisions or automatic contact between participants.
- Claims of identity verification, safeguarding certification or organisational legitimacy.

## Consequences

This approach adds a backend session layer before a browser portal can safely use the Publisher API. It is a little more work than placing a token in a frontend, but avoids teaching organisations an unsafe credential pattern and provides a sound path toward delegated roles and multi-organisation support.

The existing Publisher API remains useful for trusted server-to-server calls, controlled operator tools and tests. Its current shared bearer token remains an experimental single-operator credential until a stronger authorisation model is implemented.

## Acceptance criteria for a safe portal prototype

- No publisher token or server secret appears in browser-delivered assets or browser storage.
- Unauthenticated requests cannot access organisation records or write operations.
- Every write is authorised server-side against the signed-in user's organisation.
- Session cookies use secure settings in HTTPS deployments.
- State-changing requests have CSRF protection.
- Record updates and withdrawals preserve revision checks.
- The UI clearly distinguishes public, unlisted and restricted visibility.
- Automated tests cover unauthenticated access, cross-organisation access denial, session expiry, CSRF rejection and publisher write operations.
