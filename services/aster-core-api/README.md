# ASTER-CORE minimal HTTP API

This service is the first deployable HTTP entry point for ASTER-CORE. It is intentionally small and uses only Node.js built-in modules.

## Scope

- `GET /` — service identity and implementation status.
- `GET /health` — process health check.
- `GET /api/v1/status` — versioned status document.
- All other paths return JSON `404`.
- Non-read methods return JSON `405`.

This is a deployment foundation, not yet the FEP API, an MCP server, or an OpenAI proxy. Those capabilities are explicitly reported as unconfigured.

## Local run

Requires Node.js 20 or newer.

```sh
npm test
npm start
```

The service listens on `0.0.0.0` and uses the hosting platform's `PORT` environment variable (default `3000` for local development). `PORT` must be a decimal integer between 1 and 65535.

The process handles `SIGTERM` and `SIGINT`, attempts a graceful HTTP shutdown, and force-closes remaining connections after a 10-second grace period.

## Hostinger Web App settings

Hostinger's read-only account assessment reported Node.js 20 as the currently stored runtime. Keep the deployment and CI aligned on Node.js 20 for this release; upgrade both together in a separately tested change.

- Framework preset: Other
- Runtime: Node.js 20
- Root directory: `services/aster-core-api`
- Package manager: npm
- Build command: none
- Entry file: `src/server.mjs`
- Start command: `npm start` if the UI requests one
- Required environment variables: none

After deployment, verify:

- `https://core.aster-way.org/`
- `https://core.aster-way.org/health`
- `https://core.aster-way.org/api/v1/status`

Do not add API keys or other secrets for this first deployment.
