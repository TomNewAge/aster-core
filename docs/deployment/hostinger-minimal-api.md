# Hostinger deployment — ASTER-CORE minimal API

## Current deployment

- Domain: `core.aster-way.org`
- Application root: `services/aster-core-api`
- Runtime: Node.js 20
- Package manager: npm
- Build command: none
- Entry file: `src/server.mjs`
- Start command: `npm start`
- Environment variables: none required

The live service has been manually verified at `/`, `/health`, and `/api/v1/status`, returning the expected ASTER-CORE `0.1.0` JSON responses.

## Branch and deployment control

The Hostinger application was previously configured to use `feature/aster-core-minimal-api`. The implementation has since been merged into `foundation/open-source-v1` through PR #7.

Before the next deployment, inspect the selected branch in Hostinger and deliberately choose the intended deployment source. Do not assume that merging a pull request changes Hostinger's configured branch. Do not change the production branch or trigger a deployment as part of routine code review.

Keep Hostinger and CI on Node.js 20 for this release. A move to Node.js 22 should be a separate, tested runtime upgrade.

## Deployment boundary

This release serves a health endpoint and a service-status document only. It does not expose FEP records, MCP tools, GitHub access, or an OpenAI API proxy. No credentials or database are required.

## Verification checklist

1. Confirm the selected domain is exactly `core.aster-way.org`.
2. Confirm the application root is exactly `services/aster-core-api`.
3. Confirm the intended Git branch explicitly in Hostinger.
4. Confirm the runtime is Node.js 20.
5. Review Hostinger's detected build settings before deployment.
6. Deploy only after confirming that this target is the intended website and the reviewed commit is the intended release.
7. Verify HTTP 200 and the expected JSON payload at `/`, `/health`, and `/api/v1/status`.
8. Confirm an unknown route returns 404 and a POST request returns 405.
9. Confirm JSON responses include `cache-control: no-store`, `x-content-type-options: nosniff`, `referrer-policy: no-referrer`, `x-frame-options: DENY`, and the restrictive content security policy.

## Operational safeguards

- Do not add API keys or other secrets for this minimal deployment.
- Do not expose FEP publisher/write routes, restricted records, or child-related personal data.
- Do not claim that a capability is integrated merely because its future adapter or design exists.
- Any production deployment must be followed by endpoint verification and a recorded commit reference.
