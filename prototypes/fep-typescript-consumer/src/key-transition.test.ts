import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { createSignedKeyTransition, verifySignedKeyTransition, type ParticipantKeyTransitionStatement } from "./key-transition.js";

test("verifies dual-signed transition from old key to newly registered key", () => {
  const store = new SqliteSyncStore();
  const participantId = "https://participant.example";
  const oldPair = generateKeyPairSync("ed25519");
  const newPair = generateKeyPairSync("ed25519");
  store.registerParticipantKey(participantId, "key-old",
    oldPair.publicKey.export({ type: "spki", format: "pem" }).toString(), "2026-01-01T00:00:00.000Z");
  store.registerParticipantKey(participantId, "key-new",
    newPair.publicKey.export({ type: "spki", format: "pem" }).toString(), "2026-12-29T00:00:00.000Z");
  const statement: ParticipantKeyTransitionStatement = {
    schema: "aster-fep-key-transition", version: "0.1-alpha", participant_id: participantId,
    old_key_id: "key-old", new_key_id: "key-new",
    issued_at: "2026-12-28T00:00:00.000Z", effective_at: "2026-12-29T00:00:00.000Z",
    reason: "scheduled_rotation"
  };
  const transition = createSignedKeyTransition(statement, oldPair.privateKey, newPair.privateKey);
  assert.deepEqual(verifySignedKeyTransition(store, transition), {
    valid: true, reason: "valid", participantId, oldKeyId: "key-old", newKeyId: "key-new"
  });
  assert.deepEqual(verifySignedKeyTransition(store, { ...transition, new_key_signature: transition.old_key_signature }),
    { valid: false, reason: "new_signature_invalid" });
  store.close();
});

test("rejects malformed or temporally invalid key transition statements", () => {
  const statement: ParticipantKeyTransitionStatement = {
    schema: "aster-fep-key-transition", version: "0.1-alpha", participant_id: "https://participant.example",
    old_key_id: "same", new_key_id: "same", issued_at: "2026-12-29T00:00:00.000Z",
    effective_at: "2026-12-29T00:00:00.000Z", reason: "routine_rotation"
  };
  assert.throws(() => createSignedKeyTransition(statement, "not-a-key", "not-a-key"), /old and new key IDs/);
  const store = new SqliteSyncStore();
  const pair = generateKeyPairSync("ed25519");
  const good: ParticipantKeyTransitionStatement = { ...statement, old_key_id: "old", new_key_id: "new" };
  store.registerParticipantKey(good.participant_id, "old", pair.publicKey.export({ type: "spki", format: "pem" }).toString(), "2026-01-01T00:00:00.000Z");
  store.registerParticipantKey(good.participant_id, "new", pair.publicKey.export({ type: "spki", format: "pem" }).toString(), "2026-12-29T00:00:00.000Z");
  const invalidWindow = { ...good, issued_at: "2026-12-30T00:00:00.000Z", effective_at: "2026-12-29T00:00:00.000Z" };
  assert.throws(() => createSignedKeyTransition(invalidWindow, pair.privateKey, pair.privateKey), /effective_at/);
  store.close();
});
