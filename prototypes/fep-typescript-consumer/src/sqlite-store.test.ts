import test from "node:test";
import { DatabaseSync } from "node:sqlite";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import type { FepChange, HumanityRecord } from "./client.js";
import { SqliteSyncStore } from "./sqlite-store.js";

const record: HumanityRecord = {
  schema_version: "0.1", id: "https://participant.example/records/need/alpha", type: "need",
  publisher: { id: "https://participant.example", name: "Participant" },
  title: "Community garden tools", summary: "Tools requested by a local group",
  status: "active", visibility: "public", revision: 2, updated_at: "2026-12-28T00:00:00Z"
};

function event(sequence: number, revision: number, operation: FepChange["operation"] = "upsert"): FepChange {
  return {
    sequence, key: "need-alpha", id: record.id, type: "need", operation, revision,
    updated_at: "2026-12-28T00:00:00Z"
  };
}

test("stores participant-scoped records and checkpoints", () => {
  const store = new SqliteSyncStore();
  const target = store.targetFor("https://participant.example");
  target.upsert("need-alpha", record, event(1, 2));
  store.saveCheckpoint("https://participant.example", "opaque-checkpoint-1");

  assert.equal(store.getCheckpoint("https://participant.example"), "opaque-checkpoint-1");
  assert.equal(store.getRecord("https://participant.example", "need-alpha")?.record?.title, record.title);
  assert.equal(store.getRecord("https://other.example", "need-alpha"), null);
  assert.equal(store.listActive("https://participant.example").length, 1);
  const stored = store.getRecord("https://participant.example", "need-alpha")!;
  assert.equal(stored.sourceOperation, "upsert");
  assert.ok(stored.observedAt.length > 0);
  assert.equal(stored.contentSha256, createHash("sha256").update(JSON.stringify(record), "utf8").digest("hex"));
  store.close();
});

test("keeps tombstones and does not let replayed older events overwrite newer state", () => {
  const store = new SqliteSyncStore();
  const target = store.targetFor("https://participant.example");
  target.upsert("need-alpha", record, event(4, 2));
  target.remove("need-alpha", "withdrawn", event(5, 3, "withdrawn"));

  const tombstone = store.getRecord("https://participant.example", "need-alpha");
  assert.equal(tombstone?.state, "withdrawn");
  assert.equal(tombstone?.record, null);
  assert.equal(tombstone?.contentSha256, null);
  assert.equal(tombstone?.sourceOperation, "withdrawn");
  assert.equal(store.listActive("https://participant.example").length, 0);

  target.upsert("need-alpha", { ...record, revision: 2 }, event(4, 2));
  assert.equal(store.getRecord("https://participant.example", "need-alpha")?.state, "withdrawn");
  store.close();
});

test("allows a later revision to restore an active public record", () => {
  const store = new SqliteSyncStore();
  const target = store.targetFor("https://participant.example");
  target.remove("need-alpha", "removed", event(5, 3, "removed"));
  target.upsert("need-alpha", { ...record, revision: 4 }, event(6, 4));
  assert.equal(store.getRecord("https://participant.example", "need-alpha")?.state, "active");
  assert.equal(store.listActive("https://participant.example").length, 1);
  store.close();
});

test("rejects empty participant identifiers", () => {
  const store = new SqliteSyncStore();
  assert.throws(() => store.getCheckpoint(" "), /participantId/);
  store.close();
});


test("returns false when stale operations are rejected by revision or sequence guards", () => {
  const store = new SqliteSyncStore();
  store.upsert("https://participant.example", "need-alpha", record, event(8, 2));
  assert.equal(store.upsert("https://participant.example", "need-alpha", record, event(7, 2)), false);
  assert.equal(store.remove("https://participant.example", "need-alpha", "withdrawn", event(7, 3, "withdrawn")), false);
  assert.equal(store.upsert("https://participant.example", "need-alpha", { ...record, revision: 1 }, event(9, 1)), false);
  assert.equal(store.getRecord("https://participant.example", "need-alpha")?.lastChangeSequence, 8);
  store.close();
});


test("migrates an existing applied-event table and preserves legacy rows", () => {
  const database = new DatabaseSync(":memory:");
  database.exec(`CREATE TABLE fep_applied_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, participant_id TEXT NOT NULL, sequence INTEGER NOT NULL,
    record_key TEXT NOT NULL, record_id TEXT NOT NULL, record_type TEXT NOT NULL,
    operation TEXT NOT NULL, applied_as TEXT NOT NULL, revision INTEGER NOT NULL,
    updated_at TEXT NOT NULL, observed_at TEXT NOT NULL, UNIQUE (participant_id, sequence)
  )`);
  database.prepare(`INSERT INTO fep_applied_events
    (participant_id, sequence, record_key, record_id, record_type, operation, applied_as, revision, updated_at, observed_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run("https://participant.example", 1, "need-alpha", record.id, "need", "upsert", "upsert", 2, record.updated_at, record.updated_at);
  const store = new SqliteSyncStore(database);
  const rows = store.listAppliedEvents("https://participant.example");
  assert.equal(rows.length, 1);
  assert.equal(rows[0].result, "applied");
  store.close();
});


test("migrates projection provenance columns on an existing local records table", () => {
  const database = new DatabaseSync(":memory:");
  database.exec("CREATE TABLE fep_local_records (participant_id TEXT NOT NULL, record_key TEXT NOT NULL, record_id TEXT NOT NULL, record_type TEXT NOT NULL, revision INTEGER NOT NULL, status TEXT NOT NULL, visibility TEXT NOT NULL, updated_at TEXT NOT NULL, state TEXT NOT NULL, body_json TEXT, last_change_sequence INTEGER NOT NULL, PRIMARY KEY (participant_id, record_key))");
  database.prepare("INSERT INTO fep_local_records VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").run("https://participant.example", "need-alpha", record.id, "need", 2, "active", "public", record.updated_at, "active", JSON.stringify(record), 3);
  const store = new SqliteSyncStore(database);
  const stored = store.getRecord("https://participant.example", "need-alpha");
  assert.equal(stored?.sourceOperation, "upsert");
  assert.equal(stored?.observedAt, "");
  assert.equal(stored?.contentSha256, null);
  store.close();
});


test("verifies local content digests and detects tampered projection content", () => {
  const store = new SqliteSyncStore();
  store.upsert("https://participant.example", "need-alpha", record, event(1, 2));
  const initial = store.verifyProjectionProvenance("https://participant.example");
  assert.equal(initial.verified, 1);
  assert.equal(initial.mismatches, 0);
  store.database.prepare("UPDATE fep_local_records SET body_json = ? WHERE participant_id = ? AND record_key = ?").run(JSON.stringify({ ...record, title: "Tampered locally" }), "https://participant.example", "need-alpha");
  const tampered = store.verifyProjectionProvenance("https://participant.example");
  assert.equal(tampered.mismatches, 1);
  assert.equal(tampered.findings[0].status, "digest_mismatch");
  store.close();
});


test("persists and lists provenance verification snapshots", () => {
  const store = new SqliteSyncStore();
  const first = store.saveProvenanceCheck("https://participant.example", "2026-12-29T00:00:00.000Z");
  const second = store.saveProvenanceCheck("https://participant.example", "2026-12-29T00:01:00.000Z");
  assert.equal(first.id, 1);
  assert.equal(second.id, 2);
  const history = store.listProvenanceChecks("https://participant.example");
  assert.equal(history.length, 2);
  assert.equal(history[0].checkedAt, "2026-12-29T00:01:00.000Z");
  assert.equal(history[1].checkedAt, "2026-12-29T00:00:00.000Z");
  assert.throws(() => store.listProvenanceChecks("https://participant.example", 0), RangeError);
  store.close();
});


test("registers, verifies, and revokes participant Ed25519 keys", () => {
  const store = new SqliteSyncStore();
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const payload = JSON.stringify({ participant: "https://participant.example", statement: "test" });
  const signature = sign(null, Buffer.from(payload, "utf8"), privateKey).toString("base64url");
  store.registerParticipantKey("https://participant.example", "key-2026-01", pem, "2026-12-29T00:00:00.000Z");
  assert.deepEqual(store.verifyParticipantSignature("https://participant.example", "key-2026-01", payload, signature),
    { valid: true, reason: "valid" });
  assert.deepEqual(store.verifyParticipantSignature("https://participant.example", "key-2026-01", payload + " ", signature),
    { valid: false, reason: "invalid_signature" });
  assert.equal(store.listParticipantKeys("https://participant.example")[0].status, "active");
  assert.equal(store.revokeParticipantKey("https://participant.example", "key-2026-01", "2026-12-29T01:00:00.000Z"), true);
  assert.deepEqual(store.verifyParticipantSignature("https://participant.example", "key-2026-01", payload, signature),
    { valid: false, reason: "key_revoked" });
  assert.equal(store.revokeParticipantKey("https://participant.example", "key-2026-01"), false);
  assert.equal(store.listParticipantKeys("https://participant.example")[0].revokedAt, "2026-12-29T01:00:00.000Z");
  store.close();
});

test("rejects non-Ed25519 participant keys", () => {
  const store = new SqliteSyncStore();
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  assert.throws(() => store.registerParticipantKey("https://participant.example", "rsa-key", pem), /Ed25519/);
  store.close();
});


test("records participant key lifecycle and verifies historical signatures at signing time", () => {
  const store = new SqliteSyncStore();
  const participantId = "https://participant.example";
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const payload = "historical signed payload";
  const signature = sign(null, Buffer.from(payload, "utf8"), privateKey).toString("base64url");
  store.registerParticipantKey(participantId, "key-old", pem, "2026-01-01T00:00:00.000Z");

  assert.deepEqual(store.verifyParticipantSignatureAt(participantId, "key-old", payload, signature,
    "2026-06-01T00:00:00.000Z"), { valid: true, reason: "valid" });
  assert.equal(store.revokeParticipantKey(participantId, "key-old", "2026-12-01T00:00:00.000Z", "compromised"), true);
  assert.deepEqual(store.verifyParticipantSignatureAt(participantId, "key-old", payload, signature,
    "2026-06-01T00:00:00.000Z"), { valid: true, reason: "valid" });
  assert.deepEqual(store.verifyParticipantSignatureAt(participantId, "key-old", payload, signature,
    "2026-12-01T00:00:00.000Z"), { valid: false, reason: "key_not_valid_at_signing_time" });
  assert.deepEqual(store.listParticipantKeyEvents(participantId).map(item => [item.action, item.reason]), [
    ["revoked", "compromised"], ["registered", null]
  ]);
  store.close();
});

test("rotates participant keys atomically and preserves lifecycle history", () => {
  const store = new SqliteSyncStore();
  const participantId = "https://participant.example";
  const oldPair = generateKeyPairSync("ed25519");
  const newPair = generateKeyPairSync("ed25519");
  const oldPem = oldPair.publicKey.export({ type: "spki", format: "pem" }).toString();
  const newPem = newPair.publicKey.export({ type: "spki", format: "pem" }).toString();
  store.registerParticipantKey(participantId, "key-old", oldPem, "2026-01-01T00:00:00.000Z");
  store.rotateParticipantKey(participantId, "key-old", "key-new", newPem,
    "2026-12-29T00:00:00.000Z", "scheduled_rotation");

  assert.deepEqual(store.listParticipantKeys(participantId).map(key => [key.keyId, key.status]), [
    ["key-new", "active"], ["key-old", "revoked"]
  ]);
  assert.deepEqual(store.listParticipantKeyEvents(participantId).slice(0, 2).map(item => [item.keyId, item.action]), [
    ["key-new", "rotation_in"], ["key-old", "rotation_out"]
  ]);
  assert.throws(() => store.rotateParticipantKey(participantId, "missing", "key-third", newPem), /must exist and be active/);
  assert.equal(store.listParticipantKeys(participantId).length, 2);
  store.close();
});
