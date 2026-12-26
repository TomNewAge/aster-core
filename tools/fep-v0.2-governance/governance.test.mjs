import test from "node:test";
import assert from "node:assert/strict";
import { evaluateGovernanceDecision, getGovernanceActions } from "./governance.mjs";

const now = Date.parse("2026-12-27T00:00:00.000Z");
const policy = {
  policyId: "local-governance-node-a",
  version: 1,
  members: [
    { actorId: "requester", roles: ["steward"], status: "active" },
    { actorId: "alice", roles: ["steward"], status: "active" },
    { actorId: "bob", roles: ["security"], status: "active" },
    { actorId: "inactive", roles: ["steward"], status: "suspended" }
  ],
  rules: {
    activate: { roles: ["steward"], minApprovals: 1 },
    suspend: { roles: ["steward", "security"], minApprovals: 1 },
    reactivate: { roles: ["steward"], minApprovals: 2 },
    rotate_key: { roles: ["security"], minApprovals: 1 },
    revoke: { roles: ["security"], minApprovals: 2 },
    retire: { roles: ["steward"], minApprovals: 1 }
  }
};
function approval(actorId, action = "activate", overrides = {}) {
  return {
    actorId, approvalId: "approval-" + actorId,
    participantId: "participant-a", action,
    authenticated: true, approved: true,
    approvedAt: "2026-12-26T23:59:00.000Z", ...overrides
  };
}
function decide(action = "activate", approvals = [approval("alice", action)], overrides = {}) {
  return evaluateGovernanceDecision({
    policy, participantId: "participant-a", action,
    requestedBy: "requester", approvals, now, ...overrides
  });
}

test("approves a locally authorized decision with sufficient quorum", () => {
  const result = decide();
  assert.equal(result.outcome, "approved");
  assert.equal(result.policyId, policy.policyId);
  assert.equal(result.approvals.length, 1);
});
test("returns pending when quorum is not met", () => {
  const result = decide("revoke", [approval("bob", "revoke")]);
  assert.equal(result.outcome, "pending");
  assert.equal(result.requiredApprovals, 2);
});
test("rejects self-approval", () => {
  assert.equal(decide("activate", [approval("requester")]).reason,
    "requester_cannot_approve_own_request");
});
test("rejects duplicate approvers", () => {
  assert.equal(decide("activate", [approval("alice"), approval("alice", "activate",
    { approvalId: "approval-alice-2" })]).reason, "duplicate_approver");
});
test("rejects approval for a different participant or action", () => {
  assert.equal(decide("activate", [approval("alice", "activate",
    { participantId: "participant-b" })]).reason, "invalid_or_unbound_approval");
  assert.equal(decide("activate", [approval("alice", "revoke")]).reason,
    "invalid_or_unbound_approval");
});
test("rejects unauthorized and suspended approvers", () => {
  assert.equal(decide("rotate_key", [approval("alice", "rotate_key")]).reason,
    "approver_not_authorized_by_local_policy");
  assert.equal(decide("activate", [approval("inactive")]).reason,
    "approver_not_authorized_by_local_policy");
});
test("rejects unauthenticated approval evidence", () => {
  assert.equal(decide("activate", [approval("alice", "activate",
    { authenticated: false })]).reason, "invalid_or_unbound_approval");
});
test("rejects future-dated approval", () => {
  assert.equal(decide("activate", [approval("alice", "activate",
    { approvedAt: "2026-12-28T00:00:00.000Z" })]).reason,
    "approval_timestamp_in_future");
});
test("requires active local requester", () => {
  assert.equal(decide("activate", [approval("alice")], {
    requestedBy: "inactive"
  }).reason, "requester_not_an_active_local_governor");
});
test("rejects malformed or missing governance rules", () => {
  assert.equal(evaluateGovernanceDecision({
    policy: { ...policy, rules: {} }, participantId: "p", action: "activate",
    requestedBy: "requester", approvals: [], now
  }).reason, "missing_or_invalid_action_rule");
});
test("exposes only the defined governance actions", () => {
  assert.deepEqual(getGovernanceActions().sort(),
    ["activate", "revoke", "retire", "rotate_key", "suspend", "reactivate"].sort());
});

test("rejects reused approval IDs", () => {
  const result = decide("activate", [
    approval("alice", "activate", { approvalId: "same-id" }),
    approval("bob", "activate", { approvalId: "same-id" })
  ]);
  assert.equal(result.reason, "duplicate_approval_id");
});
test("rejects empty or malformed role rules", () => {
  const invalidPolicy = { ...policy, rules: {
    ...policy.rules, activate: { roles: [""], minApprovals: 1 }
  } };
  const result = evaluateGovernanceDecision({
    policy: invalidPolicy, participantId: "participant-a", action: "activate",
    requestedBy: "requester", approvals: [], now
  });
  assert.equal(result.reason, "missing_or_invalid_action_rule");
});
