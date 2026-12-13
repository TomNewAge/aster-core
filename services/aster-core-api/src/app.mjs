import { createServer as createHttpServer } from "node:http";

const SERVICE_NAME = "ASTER-CORE";
const API_VERSION = "0.1.0";

function sendJson(response, statusCode, payload) {
  response.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "x-frame-options": "DENY",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
  });
  response.end(JSON.stringify(payload));
}

export function createServer() {
  const server = createHttpServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://localhost");

    if (request.method !== "GET") {
      response.setHeader("allow", "GET");
      return sendJson(response, 405, {
        error: "method_not_allowed",
        message: "Only GET requests are supported."
      });
    }

    if (url.pathname === "/health" || url.pathname === "/health/") {
      return sendJson(response, 200, {
        status: "ok",
        service: SERVICE_NAME,
        version: API_VERSION
      });
    }

    if (url.pathname === "/" || url.pathname === "/api/v1/status") {
      return sendJson(response, 200, {
        service: SERVICE_NAME,
        version: API_VERSION,
        status: "operational",
        scope: "minimal-foundation",
        endpoints: {
          health: "/health",
          status: "/api/v1/status"
        },
        capabilities: {
          fep: "not_exposed",
          mcp: "not_exposed",
          openai: "not_configured",
          github: "not_connected"
        }
      });
    }

    return sendJson(response, 404, {
      error: "not_found",
      message: "The requested ASTER-CORE endpoint does not exist."
    });
  });

  // Conservative HTTP limits for a small, read-only JSON API.
  server.headersTimeout = 10_000;
  server.requestTimeout = 30_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 100;
  server.maxRequestsPerSocket = 100;

  return server;
}
