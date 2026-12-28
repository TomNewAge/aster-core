import test from "node:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { PeerReliability, PeerReliabilityStore, verifyPeerAuditBundle } from "./peer-reliability.js";
import { PeerGovernance } from "./peer-observability.js";
import { createPeerGovernanceServer, listenPeerGovernanceServer } from "./peer-governance-server.js";

const TOKEN = "aster-operator-test-token-0123456789abcdef";
const ADMIN = "aster-administrator-test-token-0123456789abcdef";
async function fixture(t: test.TestContext) {
  let now = 50_000;
  const store = new PeerReliabilityStore();
  const reliability = new PeerReliability(store, { now: () => now, maxAttempts: 1 });
  const governance = new PeerGovernance(store, { now: () => now, reliability });
  reliability.enqueue("peer:api", "msg-dead", { safe: true });
  await reliability.processOne("worker", async () => { throw Object.assign(new Error("offline"), { retryable: false }); });
  const server = createPeerGovernanceServer(governance, { operatorToken: TOKEN, operatorId: "alice", adminToken: ADMIN, adminId: "root" });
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

test("authenticated audit export is portable and independently verifiable", async t => {
  const f = await fixture(t);
  const response = await f.call("/peer-governance/api/audit/export", { headers: f.auth });
  assert.equal(response.status, 200);
  const bundle = await response.json() as any;
  assert.equal(bundle.schema, "aster-peer-audit-export-v2");
  assert.equal(verifyPeerAuditBundle(bundle).valid, true);
  assert.equal(verifyPeerAuditBundle(bundle, bundle.checkpoint.headHash).valid, true);
  const tampered = structuredClone(bundle);
  tampered.entries[0].event = "forged";
  assert.equal(verifyPeerAuditBundle(tampered).valid, false);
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


test("manual replay and operator attribution roll back together if the audit write fails", async t => {
  const f = await fixture(t);
  f.store.db.exec(`CREATE TRIGGER reject_operator_action BEFORE INSERT ON fep_peer_audit
    WHEN NEW.event='operator_action' BEGIN SELECT RAISE(ABORT,'audit_blocked'); END;`);
  const response = await f.call("/peer-governance/api/dead-letters/retry", {
    method: "POST", headers: { ...f.auth, "Content-Type": "application/json" },
    body: JSON.stringify({ peerId: "peer:api", messageId: "msg-dead" })
  });
  assert.equal(response.status, 409);
  assert.equal(f.store.get("peer:api", "msg-dead")?.state, "dead");
  assert.equal(f.governance.audit("peer:api").filter(x => x.event === "dead_letter_manual_replay").length, 0);
});

test("API validates query limits, request size, method and console security headers", async t => {
  const f = await fixture(t);
  const invalid = await f.call("/peer-governance/api/audit?limit=1001", { headers: f.auth });
  assert.equal(invalid.status, 400);
  const wrongMethod = await f.call("/peer-governance/api/summary", { method: "POST", headers: f.auth });
  assert.equal(wrongMethod.status, 405);
  const oversized = await f.call("/peer-governance/api/dead-letters/retry", {
    method: "POST", headers: { ...f.auth, "Content-Type": "application/json" },
    body: JSON.stringify({ peerId: "p", messageId: "m", padding: "x".repeat(5_000) })
  });
  assert.equal(oversized.status, 413);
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

test("operator is read/replay scoped while administrator can rotate a target token", async t => {
  const f = await fixture(t);
  const operatorDenied = await f.call("/peer-governance/api/tokens/rotate", {
    method: "POST", headers: { ...f.auth, "Content-Type": "application/json" }, body: JSON.stringify({ operatorId: "alice" })
  });
  assert.equal(operatorDenied.status, 403);
  const rotated = await f.call("/peer-governance/api/tokens/rotate", {
    method: "POST", headers: { Authorization: `Bearer ${ADMIN}`, "Content-Type": "application/json" },
    body: JSON.stringify({ operatorId: "alice" })
  });
  assert.equal(rotated.status, 200);
  const result = await rotated.json() as any;
  assert.equal(result.operatorId, "alice");
  assert.equal(typeof result.token, "string");
  const old = await f.call("/peer-governance/api/summary", { headers: f.auth });
  assert.equal(old.status, 401);
  const next = await f.call("/peer-governance/api/summary", { headers: { Authorization: `Bearer ${result.token}` } });
  assert.equal(next.status, 200);
  assert.ok(f.governance.audit("system:governance").some(x => x.event === "operator_token_rotated"));
});

test("accepted replay audit records authenticated operator identity and role", async t => {
  const f = await fixture(t);
  const r = await f.call("/peer-governance/api/dead-letters/retry", {
    method: "POST", headers: { ...f.auth, "Content-Type": "application/json" },
    body: JSON.stringify({ peerId: "peer:api", messageId: "msg-dead" })
  });
  assert.equal(r.status, 200);
  const entry = f.governance.audit("peer:api").find(x => x.event === "operator_action");
  assert.equal((entry?.detail as any).operatorId, "alice");
  assert.equal((entry?.detail as any).role, "operator");
});

test("API throttles repeated requests and returns Retry-After", async t => {
  const store = new PeerReliabilityStore();
  const governance = new PeerGovernance(store);
  const server = createPeerGovernanceServer(governance, { operatorToken: TOKEN, rateLimitMaxRequests: 2, rateLimitWindowMs: 5_000 });
  const address = await listenPeerGovernanceServer(server);
  t.after(async () => { await new Promise<void>(resolve => server.close(() => resolve())); store.close(); });
  const url = `http://${address.host}:${address.port}/peer-governance/api/summary`;
  const headers = { Authorization: `Bearer ${TOKEN}` };
  assert.equal((await fetch(url, { headers })).status, 200);
  assert.equal((await fetch(url, { headers })).status, 200);
  const blocked = await fetch(url, { headers });
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers.get("retry-after")) > 0);
});

test("unauthenticated requests are throttled per remote address", async t => {
  const store = new PeerReliabilityStore();
  const governance = new PeerGovernance(store);
  const server = createPeerGovernanceServer(governance, { operatorToken: TOKEN, rateLimitMaxRequests: 1, rateLimitWindowMs: 5_000 });
  const address = await listenPeerGovernanceServer(server);
  t.after(async () => { await new Promise<void>(resolve => server.close(() => resolve())); store.close(); });
  const url = `http://${address.host}:${address.port}/peer-governance/api/summary`;
  assert.equal((await fetch(url)).status, 401);
  const blocked = await fetch(url);
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers.get("retry-after")) > 0);
});


test("identity endpoint exposes only the authenticated principal role and operator ID", async t => {
  const f = await fixture(t);
  const response = await f.call("/peer-governance/api/auth", { headers: f.auth });
  assert.equal(response.status, 200);
  const identity = await response.json() as {schema:string;operatorId:string;role:string;expiresAt:number};
  assert.deepEqual({ schema: identity.schema, operatorId: identity.operatorId, role: identity.role }, {
    schema: "aster-peer-governance-identity", operatorId: "alice", role: "operator"
  });
  assert.ok(identity.expiresAt > Date.now());
  assert.ok(identity.expiresAt <= Date.now() + 90 * 24 * 60 * 60 * 1000 + 1_000);
});

test("JSON endpoints reject lookalike media types and do not leak internal exception text", async t => {
  const f = await fixture(t);
  const badType = await f.call("/peer-governance/api/dead-letters/retry", {
    method: "POST",
    headers: { ...f.auth, "Content-Type": "application/jsonp" },
    body: JSON.stringify({ peerId: "peer:api", messageId: "msg-dead" })
  });
  assert.equal(badType.status, 415);
  const missing = await f.call("/peer-governance/api/dead-letters/retry", {
    method: "POST",
    headers: { ...f.auth, "Content-Type": "application/json; charset=utf-8" },
    body: JSON.stringify({ peerId: "peer:api", messageId: "missing-message" })
  });
  assert.equal(missing.status, 409);
  assert.deepEqual(await missing.json(), { error: "governance_request_failed" });
});

test("console exposes administrator rotation controls but keeps them hidden for operator sessions", async t => {
  const f = await fixture(t);
  const page = await f.call("/peer-governance");
  const html = await page.text();
  assert.match(html, /id="admin-tools" hidden/);
  assert.match(html, /id="rotate-token"/);
  assert.match(html, /identity\.role!=='administrator'/);
  const admin = await f.call("/peer-governance/api/auth", { headers: { Authorization: `Bearer ${ADMIN}` } });
  assert.equal((await admin.json() as any).role, "administrator");
});


test("credential rotation and revocation API survive server restart on the same SQLite store", async t => {
  const dir = mkdtempSync(join(tmpdir(), "aster-governance-server-"));
  const file = join(dir, "governance.sqlite");
  let store = new PeerReliabilityStore(file);
  let governance = new PeerGovernance(store);
  const options = { operatorToken: TOKEN, operatorId: "alice", adminToken: ADMIN, adminId: "root" };
  let server = createPeerGovernanceServer(governance, options);
  let address = await listenPeerGovernanceServer(server);
  const call = (path: string, token: string, init: RequestInit = {}) =>
    fetch(`http://${address.host}:${address.port}${path}`, {
      ...init, headers: { Authorization: `Bearer ${token}`, ...(init.headers ?? {}) }
    });
  const rotatedResponse = await call("/peer-governance/api/tokens/rotate", ADMIN, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ operatorId: "alice" })
  });
  assert.equal(rotatedResponse.status, 200);
  const rotated = await rotatedResponse.json() as {token:string;expiresAt:number};
  assert.ok(rotated.expiresAt > Date.now());
  await new Promise<void>(resolve => server.close(() => resolve()));
  store.close();

  store = new PeerReliabilityStore(file);
  governance = new PeerGovernance(store);
  server = createPeerGovernanceServer(governance, options);
  address = await listenPeerGovernanceServer(server);
  assert.equal((await call("/peer-governance/api/summary", TOKEN)).status, 401);
  assert.equal((await call("/peer-governance/api/summary", rotated.token)).status, 200);

  const revokedResponse = await call("/peer-governance/api/tokens/revoke", ADMIN, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ operatorId: "alice" })
  });
  assert.equal(revokedResponse.status, 200);
  assert.equal((await revokedResponse.json() as any).revokedCount, 1);
  await new Promise<void>(resolve => server.close(() => resolve()));
  store.close();

  store = new PeerReliabilityStore(file);
  governance = new PeerGovernance(store);
  server = createPeerGovernanceServer(governance, options);
  address = await listenPeerGovernanceServer(server);
  assert.equal((await call("/peer-governance/api/summary", rotated.token)).status, 401);
  assert.equal((await call("/peer-governance/api/summary", ADMIN)).status, 200);
  await new Promise<void>(resolve => server.close(() => resolve()));
  store.close();
  rmSync(dir, { recursive: true, force: true });
});

test("operator cannot revoke credentials and administrator cannot revoke the last administrator", async t => {
  const f = await fixture(t);
  const operatorDenied = await f.call("/peer-governance/api/tokens/revoke", {
    method: "POST", headers: { ...f.auth, "Content-Type": "application/json" }, body: JSON.stringify({ operatorId: "alice" })
  });
  assert.equal(operatorDenied.status, 403);
  const lastAdminDenied = await f.call("/peer-governance/api/tokens/revoke", {
    method: "POST", headers: { Authorization: `Bearer ${ADMIN}`, "Content-Type": "application/json" },
    body: JSON.stringify({ operatorId: "root" })
  });
  assert.equal(lastAdminDenied.status, 409);
  assert.deepEqual(await lastAdminDenied.json(), { error: "last_active_administrator" });
});
