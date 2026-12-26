import test from "node:test";
import assert from "node:assert/strict";
import { createKeyResolver } from "./resolver.mjs";

const key = {
  kty: "OKP", crv: "Ed25519", use: "sig", alg: "EdDSA",
  kid: "node-key-1", x: "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg",
  fep_status: "active",
  fep_not_before: "2026-12-01T00:00:00Z",
  fep_not_after: "2027-01-01T00:00:00Z"
};
const body = JSON.stringify({ keys: [key] });
const headers = (values = {}) => ({
  get(name) { return values[name.toLowerCase()] ?? null; }
});
const response = ({ status = 200, values = {}, text = body, ok = status >= 200 && status < 300 } = {}) => ({
  status, ok, headers: headers(values), async text() { return text; }
});
const args = { participantOrigin: "https://node.example", jwksUrl: "/.well-known/aster-fep-jwks.json", kid: key.kid };

test("fetches and caches a same-origin HTTPS JWKS", async () => {
  let time = Date.parse("2026-12-26T12:00:00Z");
  let calls = 0;
  const resolver = createKeyResolver({
    now: () => time,
    fetchImpl: async () => { calls++; return response({ values: { "content-type": "application/jwk-set+json", "cache-control": "public, max-age=120", etag: '"v1"' } }); }
  });
  assert.equal((await resolver.resolve(args)).outcome, "found");
  assert.equal((await resolver.resolve(args)).source, "fresh_cache");
  assert.equal(calls, 1);
});

test("revalidates an expired cache with ETag and accepts 304", async () => {
  let time = Date.parse("2026-12-26T12:00:00Z");
  const seen = [];
  const resolver = createKeyResolver({
    now: () => time,
    fetchImpl: async (_url, init) => {
      seen.push(init.headers["if-none-match"]);
      return seen.length === 1
        ? response({ values: { "content-type": "application/json", "cache-control": "max-age=1", etag: '"v1"' } })
        : response({ status: 304, ok: false, values: { "cache-control": "max-age=60" }, text: "" });
    }
  });
  assert.equal((await resolver.resolve(args)).outcome, "found");
  time += 1001;
  assert.equal((await resolver.resolve(args)).outcome, "found");
  assert.deepEqual(seen, [undefined, '"v1"']);
});

test("rejects cross-origin, non-HTTPS and redirect responses", async () => {
  let calls = 0;
  const resolver = createKeyResolver({ fetchImpl: async () => { calls++; return response(); } });
  assert.equal((await resolver.resolve({ ...args, jwksUrl: "https://other.example/keys" })).outcome, "invalid");
  assert.equal((await resolver.resolve({ ...args, participantOrigin: "http://node.example" })).outcome, "invalid");
  assert.equal(calls, 0);
});

test("rejects missing or overlong cache lifetime and unexpected content type", async () => {
  for (const values of [
    { "content-type": "application/json" },
    { "content-type": "application/json", "cache-control": "max-age=301" },
    { "content-type": "text/html", "cache-control": "max-age=60" }
  ]) {
    const resolver = createKeyResolver({ fetchImpl: async () => response({ values }) });
    assert.equal((await resolver.resolve(args)).outcome, "invalid");
  }
});

test("rejects duplicate kids, private material and malformed key profiles", async () => {
  for (const candidate of [
    { keys: [key, { ...key }] },
    { keys: [{ ...key, d: "private" }] },
    { keys: [{ ...key, crv: "X25519" }] },
    { keys: [{ ...key, fep_status: "suspended" }] }
  ]) {
    const resolver = createKeyResolver({
      fetchImpl: async () => response({ values: { "content-type": "application/json", "cache-control": "max-age=60" }, text: JSON.stringify(candidate) })
    });
    assert.equal((await resolver.resolve(args)).outcome, "invalid");
  }
});

test("distinguishes unknown key from unavailable network", async () => {
  const unknown = createKeyResolver({
    fetchImpl: async () => response({ values: { "content-type": "application/json", "cache-control": "max-age=60" } })
  });
  assert.equal((await unknown.resolve({ ...args, kid: "missing" })).outcome, "unknown_key");
  const offline = createKeyResolver({ fetchImpl: async () => { throw new Error("offline"); } });
  assert.equal((await offline.resolve(args)).outcome, "unavailable");
});

test("rejects oversized JWKS response", async () => {
  const resolver = createKeyResolver({
    maxResponseBytes: 32,
    fetchImpl: async () => response({ values: { "content-type": "application/json", "cache-control": "max-age=60" } })
  });
  assert.equal((await resolver.resolve(args)).outcome, "invalid");
});


test("planned rotation publishes a replacement while retaining retired-key metadata after revalidation", async () => {
  let time = Date.parse("2026-12-26T12:00:00Z");
  let version = 1;
  let calls = 0;
  const replacement = { ...key, kid: "node-key-2", x: "11qYAYdk9Jx8X3kQvV9xK9eQq3X5y9vGm7JQ8fK8k2A" };
  const resolver = createKeyResolver({
    now: () => time,
    fetchImpl: async () => {
      calls++;
      const keys = version === 1 ? [key] : [{ ...key, fep_status: "retired" }, replacement];
      return response({
        values: { "content-type": "application/jwk-set+json", "cache-control": "max-age=1", etag: '"v' + version + '"' },
        text: JSON.stringify({ keys })
      });
    }
  });
  assert.equal((await resolver.resolve(args)).outcome, "found");
  version = 2;
  time += 1001;
  assert.equal((await resolver.resolve({ ...args, kid: replacement.kid })).outcome, "found");
  assert.equal((await resolver.resolve(args)).outcome, "found");
  assert.equal(calls, 2);
});

test("revocation becomes visible after fresh JWKS revalidation", async () => {
  let time = Date.parse("2026-12-26T12:00:00Z");
  let revoked = false;
  const resolver = createKeyResolver({
    now: () => time,
    fetchImpl: async () => response({
      values: { "content-type": "application/json", "cache-control": "max-age=1" },
      text: JSON.stringify({ keys: [revoked
        ? { ...key, fep_status: "revoked", fep_revoked_at: "2026-12-26T12:00:01Z" }
        : key] })
    })
  });
  assert.equal((await resolver.resolve(args)).key.fep_status, "active");
  revoked = true;
  time += 1001;
  const result = await resolver.resolve(args);
  assert.equal(result.outcome, "found");
  assert.equal(result.key.fep_status, "revoked");
});

test("does not serve an expired JWKS from cache when revalidation is unavailable", async () => {
  let time = Date.parse("2026-12-26T12:00:00Z");
  let online = true;
  let calls = 0;
  const resolver = createKeyResolver({
    now: () => time,
    fetchImpl: async () => {
      calls++;
      if (!online) throw new Error("simulated network outage");
      return response({
        values: { "content-type": "application/jwk-set+json", "cache-control": "max-age=300", etag: '"v1"' }
      });
    }
  });

  const initial = await resolver.resolve(args);
  assert.equal(initial.outcome, "found");
  assert.equal(initial.source, "network");

  online = false;
  time += 300001;
  const afterExpiry = await resolver.resolve(args);
  assert.equal(afterExpiry.outcome, "unavailable");
  assert.equal(afterExpiry.reason, "jwks_fetch_failed");
  assert.equal(calls, 2);
});

test("returns unavailable when a JWKS request exceeds its timeout", async () => {
  const resolver = createKeyResolver({
    timeoutMs: 20,
    fetchImpl: async (_url, init) => new Promise((resolve, reject) => {
      init.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
    })
  });
  const result = await resolver.resolve(args);
  assert.equal(result.outcome, "unavailable");
  assert.equal(result.reason, "jwks_request_timeout");
});

test("keeps the request deadline active while consuming a streamed JWKS body", async () => {
  const resolver = createKeyResolver({
    timeoutMs: 20,
    fetchImpl: async () => ({
      status: 200,
      ok: true,
      headers: headers({ "content-type": "application/json", "cache-control": "max-age=60" }),
      body: new ReadableStream({
        pull() { return new Promise(() => {}); }
      })
    })
  });
  const result = await resolver.resolve(args);
  assert.equal(result.outcome, "unavailable");
  assert.equal(result.reason, "jwks_request_timeout");
});

test("rejects invalid request timeout configuration", () => {
  assert.throws(() => createKeyResolver({ timeoutMs: 0 }), /invalid_timeout_ms/);
  assert.throws(() => createKeyResolver({ timeoutMs: 60001 }), /invalid_timeout_ms/);
});

test("cancels a streaming JWKS body as soon as the byte limit is exceeded", async () => {
  let cancelled = false;
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode("{"));
      controller.enqueue(new Uint8Array(64));
    },
    cancel() { cancelled = true; }
  });
  const resolver = createKeyResolver({
    maxResponseBytes: 32,
    fetchImpl: async () => ({
      status: 200, ok: true,
      headers: headers({ "content-type": "application/json", "cache-control": "max-age=60" }),
      body: stream
    })
  });
  const result = await resolver.resolve(args);
  assert.equal(result.outcome, "invalid");
  assert.equal(result.reason, "jwks_response_too_large");
  assert.equal(cancelled, true);
});

import { createPinnedHttpsFetch } from "../fep-v0.2-network-policy/network-policy.mjs";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";

test("key resolver uses the pinned HTTPS network policy adapter end to end", async () => {
  let dnsCalls = 0;
  let requestOptions;
  const fetchImpl = createPinnedHttpsFetch({
    resolveDns: async hostname => {
      dnsCalls++;
      assert.equal(hostname, "node.example");
      return ["1.1.1.1"];
    },
    requestImpl: (_url, options, callback) => {
      requestOptions = options;
      const req = new EventEmitter();
      req.end = () => {
        const res = new PassThrough();
        res.statusCode = 200;
        res.headers = {
          "content-type": "application/jwk-set+json",
          "cache-control": "max-age=60",
          etag: '"resolver-network-policy-v1"'
        };
        callback(res);
        res.end(body);
      };
      req.destroy = error => req.emit("error", error);
      return req;
    }
  });
  const resolver = createKeyResolver({ fetchImpl });
  const result = await resolver.resolve(args);
  assert.equal(result.outcome, "found");
  assert.equal(result.key.kid, key.kid);
  assert.equal(result.source, "network");
  assert.equal(dnsCalls, 1);
  assert.equal(requestOptions.servername, "node.example");
  assert.equal(requestOptions.rejectUnauthorized, true);
  requestOptions.lookup("node.example", {}, (error, address, family) => {
    assert.equal(error, null);
    assert.equal(address, "1.1.1.1");
    assert.equal(family, 4);
  });
});
