import { createServer, type Server } from "node:http";
import type { SyncCoordinator } from "./coordinator.js";

export interface DiagnosticsServerOptions {
  port?: number;
  host?: "127.0.0.1" | "::1" | "localhost";
}

const ROUTES = new Set(["/healthz", "/diagnostics", "/participants", "/history", "/metrics"]);

/**
 * Read-only local diagnostics HTTP server. It deliberately binds only to a
 * loopback interface; it is not an authenticated public monitoring service.
 */
export function createDiagnosticsServer(
  coordinator: SyncCoordinator,
  options: DiagnosticsServerOptions = {}
): Server {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new RangeError("port must be an integer between 0 and 65535");
  }

  return createServer((request, response) => {
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("Content-Type", "application/json; charset=utf-8");

    if (request.method !== "GET") {
      response.writeHead(405, { Allow: "GET" });
      response.end(JSON.stringify({ error: "method_not_allowed" }));
      return;
    }
    const pathname = new URL(request.url ?? "/", "http://127.0.0.1").pathname;
    if (!ROUTES.has(pathname)) {
      response.writeHead(404);
      response.end(JSON.stringify({ error: "not_found" }));
      return;
    }

    if (pathname === "/healthz") {
      response.writeHead(200);
      response.end(JSON.stringify({ status: "ok", service: "aster-fep-observability" }));
      return;
    }
    if (pathname === "/participants") {
      response.writeHead(200);
      response.end(JSON.stringify({ participants: coordinator.listHealth() }));
      return;
    }
    if (pathname === "/metrics") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const since = url.searchParams.get("since") ?? undefined;
      try {
        response.writeHead(200);
        response.end(JSON.stringify({ schema: "aster-fep-sync-metrics", version: "0.1-alpha",
          ...coordinator.getSyncMetrics(since) }));
      } catch {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "invalid_since" }));
      }
      return;
    }
    if (pathname === "/history") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "participantId_required" }));
        return;
      }
      const rawLimit = url.searchParams.get("limit");
      const limit = rawLimit === null ? 100 : Number(rawLimit);
      if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "invalid_limit" }));
        return;
      }
      try {
        response.writeHead(200);
        response.end(JSON.stringify({ participantId, runs: coordinator.getSyncHistory(participantId, limit) }));
      } catch {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "invalid_participant_id" }));
      }
      return;
    }
    response.writeHead(200);
    response.end(coordinator.exportDiagnostics());
  });
}

/** Start the server on loopback and resolve with its bound address. */
export async function listenDiagnosticsServer(
  server: Server,
  options: DiagnosticsServerOptions = {}
): Promise<{ host: string; port: number }> {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error) => reject(error);
    server.once("error", onError);
    server.listen(port, host, () => {
      server.off("error", onError);
      resolve();
    });
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Diagnostics server did not bind a TCP address");
  return { host, port: address.port };
}
