import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import {
  serializeParticipantIdentityStatement,
  signParticipantIdentityStatement,
  verifyParticipantIdentityStatement,
  type ParticipantIdentityStatement
} from "./identity.js";

const statement: ParticipantIdentityStatement = {
  schema: "aster-fep-participant-identity",
  version: "0.1-alpha",
  participant_id: "https://participant.example",
  key_id: "ed25519-2026-01",
  issued_at: "2026-12-29T00:00:00.000Z",
  expires_at: "2027-01-29T00:00:00.000Z"
};

test("serializes identity statements in fixed field order", () => {
  assert.equal(serializeParticipantIdentityStatement(statement),
    '{"schema":"aster-fep-participant-identity","version":"0.1-alpha","participant_id":"https://participant.example","key_id":"ed25519-2026-01","issued_at":"2026-12-29T00:00:00.000Z","expires_at":"2027-01-29T00:00:00.000Z"}');
  assert.throws(() => serializeParticipantIdentityStatement({ ...statement, extra: true } as never), /missing or unknown/);
  assert.throws(() => serializeParticipantIdentityStatement({ ...statement, expires_at: statement.issued_at }), /later than/);
});

test("verifies signed identity statements and enforces time and key lifecycle", () => {
  const store = new SqliteSyncStore();
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  store.registerParticipantKey(statement.participant_id, statement.key_id,
    publicKey.export({ type: "spki", format: "pem" }).toString());
  const signature = signParticipantIdentityStatement(statement, privateKey);

  assert.deepEqual(verifyParticipantIdentityStatement(store, statement, signature, new Date("2026-12-30T00:00:00.000Z")),
    { valid: true, reason: "valid", participantId: statement.participant_id, keyId: statement.key_id });
  assert.deepEqual(verifyParticipantIdentityStatement(store, statement, signature, new Date("2026-12-28T23:59:59.999Z")),
    { valid: false, reason: "not_yet_valid" });
  assert.deepEqual(verifyParticipantIdentityStatement(store, statement, signature, new Date(statement.expires_at)),
    { valid: false, reason: "expired" });
  assert.deepEqual(verifyParticipantIdentityStatement(store, { ...statement, participant_id: "https://other.example" }, signature,
    new Date("2026-12-30T00:00:00.000Z")), { valid: false, reason: "key_not_found" });
  assert.equal(store.revokeParticipantKey(statement.participant_id, statement.key_id), true);
  assert.deepEqual(verifyParticipantIdentityStatement(store, statement, signature, new Date("2026-12-30T00:00:00.000Z")),
    { valid: false, reason: "key_revoked" });
  store.close();
});

test("rejects unsupported identity statement versions", () => {
  assert.throws(() => serializeParticipantIdentityStatement({ ...statement, version: "0.2" } as never), /unsupported/);
});
