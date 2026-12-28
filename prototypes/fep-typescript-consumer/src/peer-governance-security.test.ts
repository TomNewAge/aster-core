import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { PeerGovernanceSecurity } from "./peer-governance-security.js";

const OP = "operator-token-for-security-tests-0001";
const ADMIN = "administrator-token-for-security-tests-0001";

test("RBAC distinguishes operator and administrator and denies operator token rotation", () => {
  const security = new PeerGovernanceSecurity({ operatorToken: OP, operatorId: "alice", adminToken: ADMIN, adminId: "root" });
  const operator = security.authenticate(OP)!;
  const admin = security.authenticate(ADMIN)!;
  assert.equal(operator.role, "operator");
  assert.equal(operator.operatorId, "alice");
  assert.equal(admin.role, "administrator");
  assert.throws(() => security.rotate(operator, "alice"), /forbidden/);
});

test("administrator rotation revokes the old token and returns a one-time replacement", () => {
  const security = new PeerGovernanceSecurity({ operatorToken: OP, operatorId: "alice", adminToken: ADMIN, adminId: "root" });
  const rotated = security.rotate(security.authenticate(ADMIN)!, "alice");
  assert.equal(rotated.operatorId, "alice");
  assert.equal(rotated.token.length >= 40, true);
  assert.equal(security.authenticate(OP), null);
  assert.equal(security.authenticate(rotated.token)?.operatorId, "alice");
  assert.equal(security.authenticate(rotated.token)?.role, "operator");
});

test("rate limit uses a bounded fixed window and resets after expiry", () => {
  let now = 10_000;
  const security = new PeerGovernanceSecurity({ operatorToken: OP, now: () => now, windowMs: 5_000, maxRequests: 2, maxBuckets: 2 });
  assert.equal(security.limit("ip:token").allowed, true);
  assert.equal(security.limit("ip:token").remaining, 0);
  const blocked = security.limit("ip:token");
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.retryAfterSeconds, 5);
  now += 5_000;
  assert.equal(security.limit("ip:token").allowed, true);
});

test("security rejects weak credentials, duplicate tokens and invalid limits", () => {
  assert.throws(() => new PeerGovernanceSecurity({ operatorToken: "short" }), /credential/);
  assert.throws(() => new PeerGovernanceSecurity({ operatorToken: OP, adminToken: OP }), /duplicate/);
  assert.throws(() => new PeerGovernanceSecurity({ credentials: [
    { operatorId: "same", role: "operator", token: OP },
    { operatorId: "same", role: "administrator", token: ADMIN }
  ] }), /multiple roles/);
  assert.throws(() => new PeerGovernanceSecurity({ operatorToken: OP, maxRequests: 0 }), /limits/);
});

test("explicit credentials support multiple operators and bounded rotation remains possible at capacity", () => {
  const security = new PeerGovernanceSecurity({
    credentials: [
      { operatorId: "alice", role: "operator", token: OP },
      { operatorId: "root", role: "administrator", token: ADMIN }
    ],
    maxCredentials: 2
  });
  const admin = security.authenticate(ADMIN)!;
  const rotated = security.rotate(admin, "alice");
  assert.equal(security.authenticate(OP), null);
  assert.equal(security.authenticate(rotated.token)?.operatorId, "alice");
  assert.equal(security.authenticate(ADMIN)?.role, "administrator");
  assert.throws(() => security.rotate(admin, "unknown"), /operator_not_found/);
});

test("credential capacity is enforced during bootstrap", () => {
  assert.throws(() => new PeerGovernanceSecurity({
    credentials: [
      { operatorId: "alice", role: "operator", token: OP },
      { operatorId: "root", role: "administrator", token: ADMIN }
    ],
    maxCredentials: 1
  }), /capacity/);
});


test("credential digests, rotation and revocation survive closing and reopening the SQLite database", () => {
  const dir = mkdtempSync(join(tmpdir(), "aster-credential-lifecycle-"));
  const file = join(dir, "governance.sqlite");
  let db = new DatabaseSync(file);
  let security = new PeerGovernanceSecurity({ database: db, operatorToken: OP, operatorId: "alice", adminToken: ADMIN, adminId: "root" });
  const rotated = security.rotate(security.authenticate(ADMIN)!, "alice");
  const rows = db.prepare("SELECT token_digest FROM fep_peer_credentials").all() as Array<{token_digest:string}>;
  assert.ok(rows.every(row => /^[a-f0-9]{64}$/.test(row.token_digest)));
  assert.ok(!JSON.stringify(rows).includes(OP));
  assert.ok(!JSON.stringify(rows).includes(rotated.token));
  db.close();

  db = new DatabaseSync(file);
  security = new PeerGovernanceSecurity({ database: db, operatorToken: OP, operatorId: "alice", adminToken: ADMIN, adminId: "root" });
  assert.equal(security.authenticate(OP), null, "startup secrets must not resurrect rotated credentials");
  assert.equal(security.authenticate(rotated.token)?.operatorId, "alice");
  security.revoke(security.authenticate(ADMIN)!, "alice");
  db.close();

  db = new DatabaseSync(file);
  security = new PeerGovernanceSecurity({ database: db, operatorToken: OP, operatorId: "alice", adminToken: ADMIN, adminId: "root" });
  assert.equal(security.authenticate(rotated.token), null, "revocation must survive process restart");
  assert.equal(security.authenticate(ADMIN)?.role, "administrator");
  db.close();
  rmSync(dir, { recursive: true, force: true });
});

test("credentials expire at their persisted deadline and expired bootstrap secrets are not resurrected", () => {
  const db = new DatabaseSync(":memory:");
  let now = 100_000;
  const security = new PeerGovernanceSecurity({ database: db, operatorToken: OP, adminToken: ADMIN,
    now: () => now, credentialTtlMs: 60_000 });
  assert.ok(security.authenticate(OP));
  now += 60_000;
  assert.equal(security.authenticate(OP), null);
  assert.throws(() => new PeerGovernanceSecurity({ database: db, operatorToken: OP, adminToken: ADMIN,
    now: () => now, credentialTtlMs: 60_000 }), /no active governance credentials/);
  db.close();
});

test("rotation and its audit callback roll back together if audit persistence fails", () => {
  const db = new DatabaseSync(":memory:");
  const security = new PeerGovernanceSecurity({ database: db, operatorToken: OP, adminToken: ADMIN });
  const admin = security.authenticate(ADMIN)!;
  assert.throws(() => security.rotate(admin, "local-operator", () => { throw new Error("audit_write_failed"); }), /audit_write_failed/);
  assert.ok(security.authenticate(OP), "old token must remain active after transaction rollback");
  assert.equal((db.prepare("SELECT COUNT(*) AS n FROM fep_peer_credentials").get() as {n:number}).n, 2);
  db.close();
});

test("revocation protects the last active administrator and enforces administrator RBAC", () => {
  const db = new DatabaseSync(":memory:");
  const security = new PeerGovernanceSecurity({ database: db, operatorToken: OP, adminToken: ADMIN, adminId: "root" });
  const operator = security.authenticate(OP)!;
  const admin = security.authenticate(ADMIN)!;
  assert.throws(() => security.revoke(operator, "alice"), /forbidden/);
  assert.throws(() => security.revoke(admin, "root"), /last_active_administrator/);
  const result = security.revoke(admin, "local-operator");
  assert.equal(result.revokedCount, 1);
  assert.equal(security.authenticate(OP), null);
  db.close();
});


test("administrator can renew an expired operator identity without reviving its previous token", () => {
  const db = new DatabaseSync(":memory:");
  const now = 500_000;
  const security = new PeerGovernanceSecurity({ database: db, operatorToken: OP, operatorId: "alice",
    adminToken: ADMIN, adminId: "root", now: () => now, credentialTtlMs: 60_000 });
  db.prepare("UPDATE fep_peer_credentials SET expires_at=? WHERE operator_id='alice'").run(now - 1);
  assert.equal(security.authenticate(OP), null);
  const renewed = security.rotate(security.authenticate(ADMIN)!, "alice");
  assert.equal(security.authenticate(OP), null);
  assert.equal(security.authenticate(renewed.token)?.operatorId, "alice");
  assert.equal(renewed.expiresAt, now + 60_000);
  db.close();
});
