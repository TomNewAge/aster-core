const SERVICE_NAME = "ASTER-CORE";
const API_VERSION = "0.1.0";

function sendJson(response, statusCode, payload) {
  response.writeHead(statusCode, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer"
  });
  response.end(JSON.stringify(payload));
}

export function createServer() {
  return (awaitlessCreateServer());
}

function awaitlessCreateServer() {
  // Imported lazily through the built-in module; no third-party runtime dependency.
  return newServer();
}

import { createServer as createHttpServer } from "node:http";

function newServer() {
  return createHttpServer((request, response) => {
    const url = new URL(request.url ?? "/", "http://localhost");

    if (request.method !== "GET" && request.method !== "HEAD") {
      response.setHeader("allow", "GET, HEAD");
      return sendJson(response, 405, {
        error: "method_not_allowed",
        message: "Only GET and HEAD are supported."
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
}
