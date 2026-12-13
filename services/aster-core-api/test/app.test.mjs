import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "../src/app.mjs";

async function withServer(run) {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  try {
    await run(`http://127.0.0.1:${address.port}`, server);
  } finally {
    await new Promise((resolve, reject) =>
      server.close((error) => error ? reject(error) : resolve())
    );
  }
}

function assertSecurityHeaders(response) {
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("referrer-policy"), "no-referrer");
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  assert.equal(
    response.headers.get("content-security-policy"),
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
  );
}

test("GET /health returns a minimal health document with security headers", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/health`);
    assert.equal(response.status, 200);
    assertSecurityHeaders(response);
    assert.equal(response.headers.get("content-type"), "application/json; charset=utf-8");
    const body = await response.json();
    assert.deepEqual(body, {
      status: "ok",
      service: "ASTER-CORE",
      version: "0.1.0"
    });
  });
});

test("GET / returns service status and clearly marks integrations as unconfigured", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(baseUrl);
    assert.equal(response.status, 200);
    assertSecurityHeaders(response);
    const body = await response.json();
    assert.equal(body.service, "ASTER-CORE");
    assert.equal(body.status, "operational");
    assert.equal(body.capabilities.mcp, "not_exposed");
    assert.equal(body.capabilities.openai, "not_configured");
  });
});

test("GET /api/v1/status returns the status document", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/api/v1/status`);
    assert.equal(response.status, 200);
    assertSecurityHeaders(response);
    assert.equal((await response.json()).scope, "minimal-foundation");
  });
});

test("unknown paths return JSON 404 with security headers", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/does-not-exist`);
    assert.equal(response.status, 404);
    assertSecurityHeaders(response);
    assert.equal((await response.json()).error, "not_found");
  });
});

test("non-read methods are rejected with security headers", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(baseUrl, { method: "POST" });
    assert.equal(response.status, 405);
    assert.equal(response.headers.get("allow"), "GET");
    assertSecurityHeaders(response);
  });
});

test("HTTP server applies conservative connection and request limits", async () => {
  const server = createServer();
  assert.equal(server.headersTimeout, 10_000);
  assert.equal(server.requestTimeout, 30_000);
  assert.equal(server.keepAliveTimeout, 5_000);
  assert.equal(server.maxHeadersCount, 100);
  assert.equal(server.maxRequestsPerSocket, 100);
  // The server was never started; no sockets or handles are created.
});
