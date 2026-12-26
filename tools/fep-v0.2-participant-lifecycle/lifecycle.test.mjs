import test from "node:test";
import assert from "node:assert/strict";
import { evaluateParticipantTransition, getParticipantLifecycleTransitions } from "./lifecycle.mjs";

function event(overrides = {}) {
  return {
    eventId: "evt-001", type: "participant_activated", toState: "ACTIVE",
    occurredAt: "2026-12-26T06:00:00.000Z", actorId: "steward-1",
    reasonCode: "review_complete",
    authorization: { authenticated: true, approved: true,
      approvalId: "approval-001", actorId: "steward-1" },
    ...overrides
  };
}
function evaluate(currentState, overrides = {}) {
  return evaluateParticipantTransition({ participantId: "participant-a",
    currentState, event: event(overrides), sequence: 1 });
}

test("accepts explicitly authorized activation and emits audit event", () => {
  const result = evaluate("PENDING");
  assert.equal(result.outcome, "accepted");
  assert.equal(result.state, "ACTIVE");
  assert.equal(result.auditEvent.fromState, "PENDING");
  assert.equal(result.auditEvent.approvalId, "approval-001");
});
test("rejects missing or unauthenticated authorization", () => {
  assert.equal(evaluate("PENDING", { authorization: undefined }).reason,
    "authenticated_explicit_authorization_required");
  assert.equal(evaluate("PENDING", { authorization: { authenticated: false, approved: true,
    approvalId: "a", actorId: "steward-1" } }).outcome, "rejected");
});
test("rejects actor mismatch", () => {
  const authorization = { authenticated: true, approved: true,
    approvalId: "a", actorId: "someone-else" };
  assert.equal(evaluate("PENDING", { authorization }).outcome, "rejected");
});
test("rejects transitions outside the matrix", () => {
  assert.equal(evaluate("PENDING", { toState: "RETIRED" }).reason, "transition_not_permitted");
  assert.equal(evaluate("REVOKED", { toState: "ACTIVE" }).reason, "transition_not_permitted");
});
test("requires explicit reapproval to reactivate suspended participant", () => {
  assert.equal(evaluate("SUSPENDED", { type: "participant_reactivated", toState: "ACTIVE" }).reason,
    "explicit_reapproval_required");
  const authorization = { authenticated: true, approved: true, approvalId: "a",
    actorId: "steward-1", reapproval: true };
  assert.equal(evaluate("SUSPENDED", { type: "participant_reactivated",
    toState: "ACTIVE", authorization }).outcome, "accepted");
});
test("requires explicit rotation approval to enter ROTATING", () => {
  assert.equal(evaluate("ACTIVE", { type: "rotation_started", toState: "ROTATING" }).reason,
    "approved_rotation_start_required");
  const authorization = { authenticated: true, approved: true, approvalId: "a",
    actorId: "steward-1", rotationApproval: true };
  assert.equal(evaluate("ACTIVE", { type: "rotation_started",
    toState: "ROTATING", authorization }).outcome, "accepted");
});
test("rotation completes only after approval and local anchor update", () => {
  const base = { type: "rotation_completed", toState: "ACTIVE",
    rotationResult: "rotation_approved", anchorUpdated: false };
  assert.equal(evaluate("ROTATING", base).reason,
    "approved_rotation_and_local_anchor_update_required");
  assert.equal(evaluate("ROTATING", { ...base, anchorUpdated: true }).outcome, "accepted");
});
test("supports suspension and revocation from permitted states", () => {
  assert.equal(evaluate("ACTIVE", { type: "participant_suspended", toState: "SUSPENDED" }).outcome,
    "accepted");
  assert.equal(evaluate("ACTIVE", { type: "participant_revoked", toState: "REVOKED" }).outcome,
    "accepted");
});
test("revoked and retired are terminal", () => {
  assert.deepEqual(getParticipantLifecycleTransitions().REVOKED, []);
  assert.deepEqual(getParticipantLifecycleTransitions().RETIRED, []);
});
test("rejects invalid event and sequence metadata", () => {
  assert.equal(evaluate("PENDING", { occurredAt: "not-a-date" }).reason,
    "invalid_or_incomplete_event");
  const result = evaluateParticipantTransition({ participantId: "p",
    currentState: "PENDING", event: event(), sequence: 0 });
  assert.equal(result.reason, "invalid_transition_input");
});
test("does not mutate supplied event", () => {
  const input = event();
  const before = structuredClone(input);
  evaluateParticipantTransition({ participantId: "p", currentState: "PENDING",
    event: input, sequence: 1 });
  assert.deepEqual(input, before);
});
