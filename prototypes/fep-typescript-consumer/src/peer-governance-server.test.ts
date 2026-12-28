import test from "node:test";
import assert from "node:assert/strict";
import { PeerReliability, PeerReliabilityStore } from "./peer-reliability.js";
import { PeerGovernance } from "./peer-observability.js";
import { createPeerGovernanceServer, listenPeerGovernanceServer } from "./peer-governance-server.js";

const TOKEN = "aster-operator-test-token-0123456789abcdef";
async function fixture(t: test.TestContext) {
  let now = 50_000;
  const store = new PeerReliabilityStore();
  const reliability = new PeerReliability(store, { now: () => now, maxAttempts: 1 });
  const governance = new PeerGovernance(store, { now: () => now, reliability });
  reliability.enqueue("peer:api", "msg-dead", { safe: true });
  await reliability.processOne("worker", async () => { throw Object.assign(new Error("offline"), { retryable: false }); });
  const server = createPeerGovernanceServer(governance, { operatorToken: TOKEN });
  const address = await listenPeerGovernanceServer(server);
  t.after(async () => { await new Promise<void>(resolve => server.close(() => resolve())); store.close(); });
  const base = `http://${address.host}:${address.port}`;
  const call = (path: string, init: RequestInit = {}) => fetch(base + path, init);
  const auth = { Authorization: `Bearer ${TOKEN}` };
  return { call, auth, governance, store, advance: (n: number) => { now += n; } };
}

test("peer governance API rejects missing, wrong and malformed bearer credentials", async t => {
  const f = await fixture(t);
  for (const headers of ([{}, { Authorization: "Bearer wrong-token" }, { Authorization: "Basic " + TOKEN }] as HeadersInit[])) {
    const r = await f.call("/peer-governance/api/summary", { headers });
    assert.equal(r.status, 401);
    assert.deepEqual(await r.json(), { error: "unauthorized" });
  }
});

test("authenticated API exposes summary, peer health, incidents, audit and dead letters", async t => {
  const f = await fixture(t);
  f.governance.evaluate();
  for (const path of ["/summary", "/peers", "/incidents", "/audit?limit=20", "/dead-letters"]) {
    const r = await f.call("/peer-governance/api" + path, { headers: f.auth });
    assert.equal(r.status, 200, path);
    const body = await r.json() as Record<string, unknown>;
    assert.ok(body.schema);
  }
  const peers = await (await f.call("/peer-governance/api/peers", { headers: f.auth })).json() as any;
  assert.equal(peers.peers[0].peerId, "peer:api");
  const dead = await (await f.call("/peer-governance/api/dead-letters", { headers: f.auth })).json() as any;
  assert.equal(dead.items.length, 1);
});

test("manual dead-letter replay requires authentication, strict JSON and is audited", async t => {
  const f = await fixture(t);
  const payload = { peerId: "peer:api", messageId: "msg-dead" };
  const denied = await f.call("/peer-governance/api/dead-letters/retry", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  assert.equal(denied.status, 401);
  const badType = await f.call("/peer-governance/api/dead-letters/retry", { method: "POST", headers: { ...f.auth, "Content-Type": "text/plain" }, body: JSON.stringify(payload) });
  assert.equal(badType.status, 415);
  const extra = await f.call("/peer-governance/api/dead-letters/retry", { method: "POST", headers: { ...f.auth, "Content-Type": "application/json" }, body: JSON.stringify({ ...payload, extra: true }) });
  assert.equal(extra.status, 400);
  const ok = await f.call("/peer-governance/api/dead-letters/retry", { method: "POST", headers: { ...f.auth, "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  assert.equal(ok.status, 200);
  assert.equal((await ok.json() as any).item.state, "pending");
  assert.ok(f.governance.audit("peer:api").some(x => x.event === "dead_letter_manual_replay"));
  const duplicate = await f.call("/peer-governance/api/dead-letters/retry", { method: "POST", headers: { ...f.auth, "Content-Type": "application/json" }, body: JSON.stringify(payload) });
  assert.equal(duplicate.status, 409);
});

test("API validates query limits, request size, method and console security headers", async t => {
  const f = await fixture(t);
  const invalid = await f.call("/peer-governance/api/audit?limit=1001", { headers: f.auth });
  assert.equal(invalid.status, 400);
  const wrongMethod = await f.call("/peer-governance/api/summary", { method: "POST", headers: f.auth });
  assert.equal(wrongMethod.status, 404);
  const page = await f.call("/peer-governance");
  assert.equal(page.status, 200);
  assert.equal(page.headers.get("x-frame-options"), "DENY");
  assert.equal(page.headers.get("cache-control"), "no-store");
});

test("server refuses weak operator tokens and invalid body limits", () => {
  const store = new PeerReliabilityStore();
  const governance = new PeerGovernance(store);
  assert.throws(() => createPeerGovernanceServer(governance, { operatorToken: "short" }), /32 UTF-8 bytes/);
  assert.throws(() => createPeerGovernanceServer(governance, { operatorToken: TOKEN, maxBodyBytes: 1 }), /maxBodyBytes/);
  store.close();
});
