import test from "node:test";
import assert from "node:assert/strict";
import {
  createParticipantRegistry, registerParticipant, applyParticipantEvent,
  getParticipant, getParticipantEvents
} from "./registry.mjs";

const fingerprint = "A".repeat(43);
const metadata = {
  participantId: "participant-a",
  origin: "https://node-a.example",
  jwksUri: "https://node-a.example/.well-known/jwks.json",
  keyFingerprint: fingerprint,
  registeredAt: "2026-12-27T00:00:00.000Z"
};
const authorization = {
  authenticated: true, approved: true,
  approvalId: "approval-1", actorId: "steward-1"
};
function activation(overrides = {}) {
  return {
    eventId: "event-1", type: "participant_activated", toState: "ACTIVE",
    occurredAt: "2026-12-27T00:01:00.000Z", actorId: "steward-1",
    reasonCode: "approved_onboarding", authorization, ...overrides
  };
}
function registered() {
  const result = registerParticipant(createParticipantRegistry(), metadata);
  assert.equal(result.outcome, "accepted");
  return result.registry;
}

test("creates an empty registry", () => {
  assert.deepEqual(createParticipantRegistry(), { participants: [], events: [] });
});
test("registers participant in PENDING without private key material", () => {
  const result = registerParticipant(createParticipantRegistry(), metadata);
  assert.equal(result.outcome, "accepted");
  assert.equal(result.participant.state, "PENDING");
  assert.equal(Object.hasOwn(result.participant, "privateKey"), false);
});
test("rejects duplicate participant ID and origin", () => {
  const first = registered();
  assert.equal(registerParticipant(first, metadata).reason, "participant_id_already_registered");
  assert.equal(registerParticipant(first, { ...metadata, participantId: "participant-b" }).reason,
    "participant_origin_already_registered");
});
test("rejects noncanonical or non-HTTPS participant endpoints", () => {
  assert.equal(registerParticipant(createParticipantRegistry(), {
    ...metadata, origin: "http://node-a.example"
  }).reason, "invalid_participant_metadata");
  assert.equal(registerParticipant(createParticipantRegistry(), {
    ...metadata, jwksUri: "https://other.example/jwks.json"
  }).reason, "invalid_participant_metadata");
});
test("applies an approved lifecycle event and records an audit event", () => {
  const result = applyParticipantEvent(registered(), "participant-a", activation());
  assert.equal(result.outcome, "accepted");
  assert.equal(result.participant.state, "ACTIVE");
  assert.equal(result.auditEvent.sequence, 1);
  assert.equal(getParticipantEvents(result.registry, "participant-a").length, 1);
});
test("rejects unknown participant and duplicate event IDs", () => {
  const registry = registered();
  assert.equal(applyParticipantEvent(registry, "missing", activation()).reason,
    "participant_not_found");
  const once = applyParticipantEvent(registry, "participant-a", activation());
  assert.equal(applyParticipantEvent(once.registry, "participant-a", activation()).reason,
    "duplicate_event_id");
});
test("does not mutate previous registry snapshots", () => {
  const original = registered();
  const next = applyParticipantEvent(original, "participant-a", activation());
  assert.equal(getParticipant(original, "participant-a").state, "PENDING");
  assert.equal(getParticipant(next.registry, "participant-a").state, "ACTIVE");
});
test("rejects lifecycle event without explicit authorization", () => {
  const result = applyParticipantEvent(registered(), "participant-a",
    activation({ authorization: undefined }));
  assert.equal(result.outcome, "rejected");
  assert.equal(getParticipant(registered(), "participant-a").state, "PENDING");
});
test("keeps global event sequence monotonic across participants", () => {
  const first = registerParticipant(registered(), { ...metadata,
    participantId: "participant-b", origin: "https://node-b.example",
    jwksUri: "https://node-b.example/.well-known/jwks.json" });
  const a = applyParticipantEvent(first.registry, "participant-a", activation());
  const b = applyParticipantEvent(a.registry, "participant-b",
    activation({ eventId: "event-2" }));
  assert.equal(b.auditEvent.sequence, 2);
});
test("updates public-key fingerprint only after approved rotation and anchor update", () => {
  const initial = registered();
  const start = applyParticipantEvent(initial, "participant-a", activation({
    type: "participant_activated", toState: "ACTIVE"
  }));
  const rotating = applyParticipantEvent(start.registry, "participant-a", activation({
    eventId: "event-2", type: "rotation_started", toState: "ROTATING",
    authorization: { ...authorization, rotationApproval: true }
  }));
  const nextFingerprint = "B".repeat(43);
  const completed = applyParticipantEvent(rotating.registry, "participant-a", activation({
    eventId: "event-3", type: "rotation_completed", toState: "ACTIVE",
    rotationResult: "rotation_approved", anchorUpdated: true, nextFingerprint
  }));
  assert.equal(completed.outcome, "accepted");
  assert.equal(completed.participant.keyFingerprint, nextFingerprint);
});
