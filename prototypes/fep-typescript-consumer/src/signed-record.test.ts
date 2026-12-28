import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import type { HumanityRecord } from "./client.js";
import {
  createSignedRecordEnvelope, digestFepRecord, serializeSignedRecordEnvelope,
  signRecordEnvelope, verifySignedRecord
} from "./signed-record.js";

const record: HumanityRecord = {
  schema_version: "0.1", id: "https://participant.example/records/need/alpha", type: "need",
  publisher: { id: "https://participant.example", name: "Participant" },
  title: "Community garden tools", summary: "Tools requested by a local group",
  status: "active", visibility: "public", revision: 4, updated_at: "2026-12-29T00:00:00.000Z"
};

test("creates a deterministic signed-record envelope bound to record metadata and digest", () => {
  const envelope = createSignedRecordEnvelope(record, "ed25519-2026-01",
    "2026-12-29T00:00:00.000Z", "2027-01-29T00:00:00.000Z");
  assert.equal(envelope.participant_id, record.publisher.id);
  assert.equal(envelope.record_id, record.id);
  assert.equal(envelope.record_revision, 4);
  assert.equal(envelope.record_sha256, digestFepRecord(record));
  assert.equal(serializeSignedRecordEnvelope(envelope), JSON.stringify(envelope));
  assert.throws(() => serializeSignedRecordEnvelope({ ...envelope, extra: true } as never), /missing or unknown/);
});

test("verifies signature, record binding, digest and key lifecycle", () => {
  const store = new SqliteSyncStore();
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  store.registerParticipantKey(record.publisher.id, "ed25519-2026-01",
    publicKey.export({ type: "spki", format: "pem" }).toString());
  const envelope = createSignedRecordEnvelope(record, "ed25519-2026-01",
    "2026-12-29T00:00:00.000Z", "2027-01-29T00:00:00.000Z");
  const signature = signRecordEnvelope(envelope, privateKey);
  const now = new Date("2026-12-30T00:00:00.000Z");
  assert.deepEqual(verifySignedRecord(store, record, envelope, signature, now), {
    valid: true, reason: "valid", participantId: record.publisher.id, keyId: envelope.key_id,
    recordId: record.id, recordRevision: 4
  });
  assert.deepEqual(verifySignedRecord(store, { ...record, title: "Altered title" }, envelope, signature, now),
    { valid: false, reason: "digest_mismatch" });
  assert.deepEqual(verifySignedRecord(store, { ...record, revision: 5 }, envelope, signature, now),
    { valid: false, reason: "record_mismatch" });
  assert.deepEqual(verifySignedRecord(store, record, envelope, signature, new Date(envelope.expires_at)),
    { valid: false, reason: "expired" });
  assert.equal(store.revokeParticipantKey(record.publisher.id, envelope.key_id), true);
  assert.deepEqual(verifySignedRecord(store, record, envelope, signature, now),
    { valid: false, reason: "key_revoked" });
  store.close();
});

test("rejects malformed envelope and wrong signature", () => {
  const store = new SqliteSyncStore();
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  store.registerParticipantKey(record.publisher.id, "key-a", publicKey.export({ type: "spki", format: "pem" }).toString());
  const envelope = createSignedRecordEnvelope(record, "key-a",
    "2026-12-29T00:00:00.000Z", "2027-01-29T00:00:00.000Z");
  const signature = signRecordEnvelope(envelope, privateKey);
  assert.deepEqual(verifySignedRecord(store, record, envelope, signature + "x", new Date("2026-12-30T00:00:00.000Z")),
    { valid: false, reason: "invalid_signature" });
  assert.deepEqual(verifySignedRecord(store, record, { ...envelope, record_sha256: "bad" }, signature,
    new Date("2026-12-30T00:00:00.000Z")), { valid: false, reason: "invalid_envelope" });
  store.close();
});
