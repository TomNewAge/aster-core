import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "../src/app.mjs";

async function withServer(run) {
  const server = createServer();
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  try {
    await run(`http://127.0.0.1:${address.port}`);
  } finally {
    await new Promise((resolve, reject) =>
      server.close((error) => error ? reject(error) : resolve())
    );
  }
}

test("GET /health returns a minimal health document", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/health`);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-store");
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
    assert.equal((await response.json()).scope, "minimal-foundation");
  });
});

test("unknown paths return JSON 404", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(`${baseUrl}/does-not-exist`);
    assert.equal(response.status, 404);
    assert.equal((await response.json()).error, "not_found");
  });
});

test("non-read methods are rejected", async () => {
  await withServer(async (baseUrl) => {
    const response = await fetch(baseUrl, { method: "POST" });
    assert.equal(response.status, 405);
    assert.equal(response.headers.get("allow"), "GET, HEAD");
  });
});
