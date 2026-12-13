# ADR-0006: ASTER AI integration architecture

- Status: Proposed
- Date: 2026-12-13
- Decision owners: ASTER-WAY maintainers
- Scope: ChatGPT integration, public ASTER-WAY assistant, and GitHub interoperability

## Context

ASTER-CORE already defines the Federated Exchange Protocol (FEP) and an experimental HTTP reference implementation. ASTER-WAY now intends to provide three connected capabilities:

1. Let ChatGPT retrieve approved ASTER-CORE knowledge and invoke explicitly exposed tools.
2. Offer an ASTER-WAY conversational assistant on the public website.
3. Connect AI workflows to the ASTER-CORE GitHub repository for source, documentation, issue, and release awareness.

These capabilities should share clear service boundaries without coupling the FEP specification to a particular AI vendor or user interface.

## Decision

Adopt a layered integration with three independently controlled adapters over shared ASTER-CORE services.

### A. ChatGPT integration: remote MCP adapter

- Expose a remote Model Context Protocol (MCP) endpoint on the ASTER-CORE service domain.
- Keep MCP as an adapter layer; do not add MCP-specific concepts to the FEP protocol or its schemas.
- Initial tools are read-only: service health/version, FEP discovery metadata, list public records, retrieve a public record, and retrieve approved documentation.
- Every tool must have a narrow description, validated inputs, bounded output, timeouts, and structured errors.
- Require HTTPS and authentication appropriate to the ChatGPT connection model. Never place API keys, bearer tokens, or GitHub credentials in prompts, browser code, repository files, or tool output.
- Do not expose publisher/write operations in the initial release.

### B. Public website assistant

- Add a conversational interface to ASTER-WAY using the OpenAI API from a server-side backend.
- The browser must never receive the OpenAI API key. Requests pass through a server-side endpoint with authentication or abuse controls, rate limits, input/output size limits, and privacy-conscious logging.
- Ground answers in approved ASTER-WAY public content and FEP records. Clearly distinguish sourced facts, project intentions, hypotheses, and unavailable information.
- Keep the website assistant separate from the ChatGPT MCP client: both may call shared ASTER-CORE services, but neither should depend on the other being online.
- Do not allow public visitors to trigger GitHub writes or FEP publishing actions.

### C. GitHub interoperability

- Treat GitHub as the source of truth for source code, schemas, protocol specifications, tests, issues, and releases.
- Integrate through GitHub's supported API and narrowly scoped credentials (prefer a GitHub App or fine-grained token where appropriate).
- Begin with read-only repository, file, commit, release, issue, and pull-request retrieval.
- Any future write operation must be separately authorized, logged, reviewable, and protected by explicit confirmation. Changes to protected branches must go through pull requests and CI.
- Do not mirror secrets or private account data into ASTER-CORE.

## Shared architecture

```text
ChatGPT app (MCP)             ASTER-WAY website assistant
        |                               |
        v                               v
        +------ ASTER-CORE service layer ------+
                       |
             +---------+----------+
             |                    |
       FEP HTTP adapter      GitHub adapter
             |                    |
       FEP records/API       GitHub repository
             |
       approved public knowledge
```

The service layer owns validation, access policy, rate limiting, audit events, and stable response contracts. Adapters translate external requests into those contracts.

## Security and privacy requirements

- HTTPS only in production.
- Secrets supplied through deployment environment variables or a managed secret store.
- Separate credentials and permissions for MCP, website assistant, and GitHub access.
- Least privilege; read-only by default.
- Validate all inputs and treat retrieved repository content and public records as untrusted data, not executable instructions.
- Protect against prompt injection by keeping tool instructions separate from retrieved content and by constraining tools to explicit operations.
- Apply rate limits, request size limits, timeouts, and safe error responses.
- Avoid logging prompts or personal data unless strictly necessary; define retention and disclose relevant processing to users.
- Provide health checks and operational logs without exposing secrets.

## Deployment approach

- Confirm the current runtime and deployment model for `core.aster-way.org` before selecting the MCP adapter implementation.
- Keep the existing FEP reference implementation intact while the adapter is developed.
- Deploy the MCP endpoint as an independently testable service or process behind the existing HTTPS domain.
- Deploy the website assistant through the website's server-side runtime; keep the OpenAI key server-side.
- Use separate environment configuration for development, staging, and production.

## Delivery phases and acceptance criteria

### Phase 0 — Verify foundations
- Confirm active deployment, runtime, HTTPS, DNS, and existing FEP routes.
- Confirm which branch is the canonical development/integration base.
- Document data sources and public/private boundaries.

### Phase 1 — Read-only MCP
- Implement MCP discovery and the initial read-only tools.
- Add unit and integration tests, including invalid inputs, unauthorized requests, oversized output, timeouts, and prompt-injection-shaped content.
- Verify the endpoint from an external MCP client and from ChatGPT where account capabilities permit.
- No write tools in this phase.

### Phase 2 — Website assistant
- Implement a server-side OpenAI API integration and a minimal accessible chat UI.
- Ground responses in approved content and expose source references where possible.
- Add abuse controls, privacy notice, rate limits, and operational monitoring.

### Phase 3 — GitHub read integration
- Add scoped read-only access to repository content and development metadata.
- Keep retrieved content clearly attributed and untrusted.
- Test permission boundaries and credential rotation.

### Phase 4 — Controlled actions (separate approval)
- Consider specific write workflows only after read-only operations are stable.
- Require explicit user confirmation, least-privilege credentials, audit trails, pull requests, and CI.
- Do not enable arbitrary shell, arbitrary Git operations, or unrestricted repository writes.

## Consequences

### Positive
- One coherent integration architecture serves ChatGPT, the public website, and GitHub workflows.
- FEP remains vendor-neutral and independent from AI-specific interfaces.
- Read-only access provides useful capabilities with a smaller security surface.
- Each adapter can be tested and deployed independently.

### Trade-offs
- Additional service boundaries and deployment configuration must be maintained.
- Website chat requires separate API usage controls, privacy disclosures, and cost monitoring.
- GitHub integration requires careful credential management and API permission design.
- ChatGPT custom-app availability and setup depend on the user's ChatGPT plan, workspace policy, and supported client.

## Open questions

- What runtime and process model currently serves `core.aster-way.org`?
- Is the FEP reference server deployed there, or is the subdomain currently a separate Node.js application?
- Which ASTER-WAY website content is approved for public retrieval by the assistant?
- Which ChatGPT account/workspace will own and test the custom MCP app?
- What privacy notice and retention policy should govern website conversations?
