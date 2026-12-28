import test from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { FepClient, FepError } from "./client.js";

const record = {
  schema_version: "0.1",
  id: "https://b.example.test/records/need/one",
  type: "need",
  publisher: { id: "https://b.example.test/org", name: "Participant B" },
  title: "Seeking mentors",
  summary: "A synthetic interoperability fixture.",
  language: "en",
  status: "active",
  visibility: "public",
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
  revision: 1,
  details: { category: "skills", priority: "normal", fulfillment_mode: "volunteer" }
};

let server: Server;
let origin: string;
let requestsToEmbeddedUrl = 0;
let oversizedDiscovery = false;
const etag = '"fixture-v1"';

test("independent TypeScript consumer reads an FEP 0.1 participant", async (t) => {
  server = createServer((req, res) => {
    const path = new URL(req.url ?? "/", origin).pathname;
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    if (path === "/.well-known/humanity-federation") {
      if (oversizedDiscovery) {
        res.end(JSON.stringify({ padding: "x".repeat(1024 * 1024 + 64) }));
        return;
      }
      res.end(JSON.stringify({
        protocol: "aster-fep",
        protocol_version: "0.1",
        participant: { id: "https://b.example.test/org", name: "Participant B" },
        origin,
        records_endpoint: origin + "/federation/v1/records",
        supported_record_types: ["initiative", "need", "offer", "resource"],
        supported_visibility: ["public", "unlisted"],
        capabilities: {
          list_records: true, retrieve_record: true, conditional_requests: true,
          cursor_pagination: true, restricted_records: false, write_api: false
        },
        updated_at: "2026-12-01T00:00:00Z"
      }));
      return;
    }
    if (path === "/federation/v1/records") {
      res.end(JSON.stringify({
        protocol: "aster-fep",
        protocol_version: "0.1",
        items: [{
          key: "need-one",
          record_url: origin + "/federation/v1/records/need-one",
          id: record.id,
          type: "need",
          updated_at: record.updated_at
        }],
        next_cursor: null
      }));
      return;
    }
    if (path === "/federation/v1/records/need-one") {
      res.setHeader("ETag", etag);
      if (req.headers["if-none-match"] === etag) {
        res.statusCode = 304;
        res.end();
        return;
      }
      res.end(JSON.stringify(record));
      return;
    }
    if (path === "/federation/v1/records/unsafe-link") {
      res.end(JSON.stringify({ ...record, links: [{ url: "http://169.254.169.254/latest/meta-data", relation: "external" }] }));
      return;
    }
    if (path === "/metadata") {
      requestsToEmbeddedUrl++;
      res.end("{}");
      return;
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ error: { code: "record_not_found", message: "Not found" } }));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  origin = `http://127.0.0.1:${address.port}`;
  t.after(async () => new Promise<void>((resolve, reject) =>
    server.close((error) => error ? reject(error) : resolve())
  ));

  const client = new FepClient(origin, true);
  const discovery = await client.discover();
  assert.equal(discovery.participant.name, "Participant B");

  const listing = await client.listRecords({ limit: 25 });
  assert.equal(listing.items.length, 1);
  assert.equal(listing.items[0].key, "need-one");

  const retrieved = await client.getRecord("need-one");
  assert.equal(retrieved.record?.title, "Seeking mentors");
  assert.equal(retrieved.notModified, false);

  const unchanged = await client.getRecord("need-one", retrieved.etag);
  assert.equal(unchanged.notModified, true);

  const unsafe = await client.getRecord("unsafe-link");
  assert.equal(unsafe.record?.links instanceof Array, true);
  assert.equal(requestsToEmbeddedUrl, 0, "consumer must not automatically fetch embedded URLs");

  oversizedDiscovery = true;
  try {
    await assert.rejects(() => new FepClient(origin, true).discover(),
      (error: unknown) => error instanceof FepError && /1 MiB limit/.test(error.message));
  } finally {
    oversizedDiscovery = false;
  }
});

test("rejects a discovery endpoint on a different origin", async () => {
  const bad = new FepClient(origin, true);
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response(JSON.stringify({
    protocol: "aster-fep",
    protocol_version: "0.1",
    participant: { id: "https://b.example.test/org", name: "Participant B" },
    origin,
    records_endpoint: "http://127.0.0.1:9/federation/v1/records",
    supported_record_types: ["need"],
    supported_visibility: ["public"],
    capabilities: { list_records: true, retrieve_record: true },
    updated_at: "2026-12-01T00:00:00Z"
  }), { status: 200 })) as typeof fetch;
  try {
    await assert.rejects(() => bad.discover(), FepError);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("rejects unsafe record keys before making a request", async () => {
  const client = new FepClient(origin, true);
  await assert.rejects(() => client.getRecord("../metadata"), FepError);
});
