import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import {
  applyVerifiedKeyRecovery, digestRecoveryPublicKey, signKeyRecoveryStatement,
  verifyKeyRecovery, verifyKeyRecoveryFromRegistry, type KeyRecoveryStatement
} from "./key-recovery.js";

const pem = (key: ReturnType<typeof generateKeyPairSync>["publicKey"]) =>
  key.export({ type: "spki", format: "pem" }).toString();

function statement(participantId: string, publicKeyPem: string): KeyRecoveryStatement {
  return {
    schema: "aster-fep-key-recovery", version: "0.1-alpha", participant_id: participantId,
    policy_version: "v1", old_key_id: "old", new_key_id: "new",
    new_public_key_sha256: digestRecoveryPublicKey(publicKeyPem),
    issued_at: "2026-12-29T00:00:00.000Z", effective_at: "2026-12-29T00:00:00.000Z",
    expires_at: "2026-12-30T00:00:00.000Z", reason: "lost_key"
  };
}

test("accepts threshold-authorized recovery with new-key proof", () => {
  const next = generateKeyPairSync("ed25519");
  const a = generateKeyPairSync("ed25519");
  const b = generateKeyPairSync("ed25519");
  const c = generateKeyPairSync("ed25519");
  const nextPem = pem(next.publicKey);
  const recovery = signKeyRecoveryStatement(statement("participant:one", nextPem), next.privateKey, [
    { authority_id: "a", private_key: a.privateKey }, { authority_id: "b", private_key: b.privateKey }
  ]);
  const policy = { threshold: 2, authorities: [
    { authority_id: "a", public_key_pem: pem(a.publicKey) },
    { authority_id: "b", public_key_pem: pem(b.publicKey) },
    { authority_id: "c", public_key_pem: pem(c.publicKey) }
  ] };
  assert.deepEqual(verifyKeyRecovery(recovery, nextPem, policy, new Date("2026-12-29T01:00:00.000Z")), {
    valid: true, reason: "valid", participantId: "participant:one", oldKeyId: "old",
    newKeyId: "new", validAuthorityCount: 2, threshold: 2
  });
});

test("rejects insufficient authorities, expiry and mismatched new key", () => {
  const next = generateKeyPairSync("ed25519");
  const a = generateKeyPairSync("ed25519");
  const b = generateKeyPairSync("ed25519");
  const nextPem = pem(next.publicKey);
  const recovery = signKeyRecoveryStatement(statement("participant:one", nextPem), next.privateKey,
    [{ authority_id: "a", private_key: a.privateKey }]);
  const policy = { threshold: 2, authorities: [
    { authority_id: "a", public_key_pem: pem(a.publicKey) },
    { authority_id: "b", public_key_pem: pem(b.publicKey) }
  ] };
  assert.deepEqual(verifyKeyRecovery(recovery, nextPem, policy, new Date("2026-12-29T01:00:00.000Z")),
    { valid: false, reason: "insufficient_authorities" });
  assert.deepEqual(verifyKeyRecovery(recovery, nextPem, policy, new Date("2027-01-01T00:00:00.000Z")),
    { valid: false, reason: "expired" });
  assert.deepEqual(verifyKeyRecovery(recovery, pem(generateKeyPairSync("ed25519").publicKey), policy,
    new Date("2026-12-29T01:00:00.000Z")), { valid: false, reason: "key_digest_mismatch" });
});

test("applies verified recovery atomically and makes replay idempotent", () => {
  const store = new SqliteSyncStore();
  const old = generateKeyPairSync("ed25519");
  const next = generateKeyPairSync("ed25519");
  const auth = generateKeyPairSync("ed25519");
  const participantId = "participant:recovery";
  store.registerParticipantKey(participantId, "old", pem(old.publicKey), "2026-01-01T00:00:00.000Z");
  const nextPem = pem(next.publicKey);
  const recovery = signKeyRecoveryStatement(statement(participantId, nextPem), next.privateKey,
    [{ authority_id: "authority", private_key: auth.privateKey }]);
  const policy = { threshold: 1, authorities: [{ authority_id: "authority", public_key_pem: pem(auth.publicKey) }] };
  const first = applyVerifiedKeyRecovery(store, recovery, nextPem, policy, new Date("2026-12-29T01:00:00.000Z"));
  const second = applyVerifiedKeyRecovery(store, recovery, nextPem, policy, new Date("2026-12-29T01:00:00.000Z"));
  assert.equal(first.applied, true);
  assert.equal(second.applied, false);
  assert.deepEqual(store.listParticipantKeys(participantId).map(k => [k.keyId, k.status]),
    [["new", "active"], ["old", "revoked"]]);
  store.close();
});

test("stores immutable policy snapshots and verifies by referenced version", () => {
  const store = new SqliteSyncStore();
  const a = generateKeyPairSync("ed25519");
  const b = generateKeyPairSync("ed25519");
  const next = generateKeyPairSync("ed25519");
  const participantId = "participant:policy";
  store.registerRecoveryAuthority(participantId, "a", pem(a.publicKey));
  store.registerRecoveryAuthority(participantId, "b", pem(b.publicKey));
  store.createRecoveryPolicy(participantId, "v1", 2, ["a", "b"], "2026-12-28T00:00:00.000Z");
  const nextPem = pem(next.publicKey);
  const recovery = signKeyRecoveryStatement(statement(participantId, nextPem), next.privateKey, [
    { authority_id: "a", private_key: a.privateKey }, { authority_id: "b", private_key: b.privateKey }
  ]);
  assert.equal(verifyKeyRecoveryFromRegistry(store, recovery, nextPem, new Date("2026-12-29T01:00:00.000Z")).valid, true);
  assert.throws(() => store.createRecoveryPolicy(participantId, "v1", 1, ["a"], "2026-12-29T00:00:00.000Z"));
  assert.equal(store.revokeRecoveryAuthority(participantId, "a", "2026-12-29T02:00:00.000Z"), true);
  assert.equal(store.getRecoveryPolicy(participantId, "v1")?.authorities.length, 2);
  assert.throws(() => store.createRecoveryPolicy(participantId, "v2", 1, ["a", "b"]), /active/);
  assert.deepEqual(store.listRecoveryAuthorities(participantId).map(a => [a.authorityId, a.status]),
    [["a", "revoked"], ["b", "active"]]);
  store.close();
});
