import test from "node:test";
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
