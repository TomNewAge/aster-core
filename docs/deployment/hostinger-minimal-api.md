# Hostinger deployment — ASTER-CORE minimal API

## Deployment target

- Domain: `core.aster-way.org`
- Application root: `services/aster-core-api`
- Framework preset: Other
- Runtime: Node.js 20 (matches the runtime reported by the read-only Hostinger assessment)
- Package manager: npm
- Build command: none
- Entry file: `src/server.mjs`
- Start command: `npm start`
- Environment variables: none required

Keep Hostinger and CI on Node.js 20 for this release. A move to Node.js 22 should be a separate, tested runtime upgrade.

## Deployment boundary

This first release only serves a health endpoint and a service-status document. It does not expose FEP records, MCP tools, GitHub access, or an OpenAI API proxy. No credentials or database are required.

## Verification checklist

1. Confirm the selected domain is exactly `core.aster-way.org`.
2. Confirm the application root is exactly `services/aster-core-api`.
3. Confirm the selected branch is `feature/aster-core-minimal-api` for this preview deployment.
4. Confirm the runtime is Node.js 20.
5. Review Hostinger's detected build settings before deployment.
6. Deploy only after confirming that this target is the intended website.
7. Verify HTTP 200 and the expected JSON payload at `/`, `/health`, and `/api/v1/status`.
8. Confirm an unknown route returns 404 and a POST request returns 405.

Do not configure automatic deployment to the production branch until the pull request has been reviewed and merged.
