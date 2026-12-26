const ACTIONS = new Set([
  "activate", "suspend", "reactivate", "rotate_key", "revoke", "retire"
]);

function validText(value) {
  return typeof value === "string" && value.trim().length > 0;
}

/**
 * Evaluate a locally governed participant decision.
 * The caller must authenticate identities and approval records before invoking
 * this evaluator. No global authority, network lookup, or persistence exists here.
 */
export function evaluateGovernanceDecision({ policy, participantId, action,
  requestedBy, approvals, now = Date.now() }) {
  if (!policy || typeof policy !== "object" || !validText(policy.policyId) ||
      !Number.isSafeInteger(policy.version) || policy.version < 1 ||
      !validText(participantId) || !ACTIONS.has(action) ||
      !validText(requestedBy) || !Array.isArray(approvals) ||
      !Number.isFinite(now)) {
    return { outcome: "invalid", reason: "invalid_governance_decision_input" };
  }

  const rule = policy.rules?.[action];
  if (!rule || !Array.isArray(rule.roles) ||
      !Number.isSafeInteger(rule.minApprovals) || rule.minApprovals < 1 ||
      rule.minApprovals > 10 || rule.roles.length === 0 ||
      rule.roles.some((role) => !validText(role))) {
    return { outcome: "invalid", reason: "missing_or_invalid_action_rule" };
  }

  const members = Array.isArray(policy.members) ? policy.members : [];
  const memberById = new Map();
  for (const member of members) {
    if (!validText(member?.actorId) || memberById.has(member.actorId) ||
        !Array.isArray(member.roles) || !["active", "suspended"].includes(member.status)) {
      return { outcome: "invalid", reason: "invalid_or_duplicate_governance_member" };
    }
    memberById.set(member.actorId, member);
  }
  if (!memberById.has(requestedBy) || memberById.get(requestedBy).status !== "active") {
    return { outcome: "rejected", reason: "requester_not_an_active_local_governor" };
  }

  const seen = new Set();
  const seenApprovalIds = new Set();
  const accepted = [];
  for (const approval of approvals) {
    if (!validText(approval?.actorId) || !validText(approval?.approvalId) ||
        approval.authenticated !== true || approval.approved !== true ||
        approval.participantId !== participantId || approval.action !== action ||
        !Number.isFinite(Date.parse(approval.approvedAt))) {
      return { outcome: "rejected", reason: "invalid_or_unbound_approval" };
    }
    if (seen.has(approval.actorId)) {
      return { outcome: "rejected", reason: "duplicate_approver" };
    }
    if (seenApprovalIds.has(approval.approvalId)) {
      return { outcome: "rejected", reason: "duplicate_approval_id" };
    }
    seen.add(approval.actorId);
    seenApprovalIds.add(approval.approvalId);
    if (approval.actorId === requestedBy) {
      return { outcome: "rejected", reason: "requester_cannot_approve_own_request" };
    }
    const member = memberById.get(approval.actorId);
    if (!member || member.status !== "active" ||
        !member.roles.some((role) => rule.roles.includes(role))) {
      return { outcome: "rejected", reason: "approver_not_authorized_by_local_policy" };
    }
    if (Date.parse(approval.approvedAt) > now) {
      return { outcome: "rejected", reason: "approval_timestamp_in_future" };
    }
    accepted.push({
      actorId: approval.actorId,
      approvalId: approval.approvalId,
      approvedAt: new Date(Date.parse(approval.approvedAt)).toISOString()
    });
  }

  if (accepted.length < rule.minApprovals) {
    return {
      outcome: "pending",
      reason: "governance_quorum_not_met",
      requiredApprovals: rule.minApprovals,
      acceptedApprovals: accepted.length
    };
  }

  return {
    outcome: "approved",
    policyId: policy.policyId,
    policyVersion: policy.version,
    participantId,
    action,
    requestedBy,
    approvals: accepted,
    approvedAt: new Date(now).toISOString()
  };
}

export function getGovernanceActions() {
  return [...ACTIONS];
}
