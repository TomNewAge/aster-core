import test from "node:test";
import assert from "node:assert/strict";
import {
  createAuditLog, appendAuditEvent, verifyAuditLog, createTransparencyCheckpoint
} from "./audit.mjs";

function event(overrides = {}) {
  return {
    eventId: "evt-001", participantId: "participant-a",
    type: "participant_activated", fromState: "PENDING", toState: "ACTIVE",
    occurredAt: "2026-12-27T02:00:00.000Z",
    actorId: "steward-1", approvalId: "approval-1",
    reasonCode: "approved_onboarding", ...overrides
  };
}
function append(log, item) {
  const result = appendAuditEvent(log, item);
  assert.equal(result.outcome, "accepted");
  return result.log;
}

test("creates a valid empty audit log", () => {
  const log = createAuditLog();
  assert.equal(verifyAuditLog(log).outcome, "valid");
  assert.equal(verifyAuditLog(log).entryCount, 0);
});
test("appends events in order and verifies the hash chain", () => {
  const first = append(createAuditLog(), event());
  const second = append(first, event({ eventId: "evt-002", type: "participant_suspended",
    fromState: "ACTIVE", toState: "SUSPENDED" }));
  const result = verifyAuditLog(second);
  assert.equal(result.outcome, "valid");
  assert.equal(result.entryCount, 2);
  assert.equal(second.entries[1].previousHash, second.entries[0].entryHash);
});
test("rejects malformed and duplicate events", () => {
  const log = append(createAuditLog(), event());
  assert.equal(appendAuditEvent(log, event()).reason, "duplicate_event_id");
  assert.equal(appendAuditEvent(log, event({ actorId: "" })).reason, "invalid_audit_event");
});
test("detects altered event content", () => {
  const log = append(createAuditLog(), event());
  const tampered = structuredClone(log);
  tampered.entries[0].event.toState = "REVOKED";
  assert.equal(verifyAuditLog(tampered).reason, "audit_entry_hash_mismatch");
});
test("detects altered entry hash and head hash", () => {
  const log = append(createAuditLog(), event());
  const badEntry = structuredClone(log);
  badEntry.entries[0].entryHash = "f".repeat(64);
  assert.equal(verifyAuditLog(badEntry).reason, "audit_entry_hash_mismatch");
  const badHead = { ...log, headHash: "e".repeat(64) };
  assert.equal(verifyAuditLog(badHead).reason, "audit_head_hash_mismatch");
});
test("detects deletion, reordering, and sequence gaps", () => {
  const first = append(createAuditLog(), event());
  const log = append(first, event({ eventId: "evt-002", type: "participant_suspended",
    fromState: "ACTIVE", toState: "SUSPENDED" }));
  assert.equal(verifyAuditLog({ ...log, entries: [log.entries[1]], headHash: log.headHash }).outcome,
    "invalid");
  assert.equal(verifyAuditLog({ ...log, entries: [...log.entries].reverse() }).outcome, "invalid");
  const gap = structuredClone(log);
  gap.entries[1].sequence = 3;
  assert.equal(verifyAuditLog(gap).outcome, "invalid");
});
test("previous log snapshots remain unchanged", () => {
  const original = createAuditLog();
  append(original, event());
  assert.equal(original.entries.length, 0);
});
test("creates deterministic checkpoint descriptor for a valid log", () => {
  const log = append(createAuditLog(), event());
  const a = createTransparencyCheckpoint(log, "2026-12-27T02:05:00.000Z");
  const b = createTransparencyCheckpoint(log, "2026-12-27T02:05:00.000Z");
  assert.equal(a.outcome, "accepted");
  assert.deepEqual(a, b);
  assert.equal(a.checkpoint.entryCount, 1);
  assert.equal(a.checkpoint.headHash, log.headHash);
});
test("rejects checkpoint creation for invalid log or timestamp", () => {
  assert.equal(createTransparencyCheckpoint(createAuditLog(), "bad-date").outcome, "invalid");
  assert.equal(createTransparencyCheckpoint({ entries: [] }, "2026-12-27T02:05:00Z").outcome,
    "invalid");
});
