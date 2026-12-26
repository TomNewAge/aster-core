const STATES = new Set(["PENDING", "ACTIVE", "ROTATING", "SUSPENDED", "REVOKED", "RETIRED"]);

const TRANSITIONS = {
  PENDING: new Set(["ACTIVE", "REVOKED"]),
  ACTIVE: new Set(["ROTATING", "SUSPENDED", "REVOKED", "RETIRED"]),
  ROTATING: new Set(["ACTIVE", "SUSPENDED", "REVOKED"]),
  SUSPENDED: new Set(["ACTIVE", "REVOKED", "RETIRED"]),
  REVOKED: new Set(),
  RETIRED: new Set()
};

/**
 * Evaluate one participant lifecycle transition without mutating state.
 * Authorization evidence must already be authenticated by the caller's
 * independent governance process. This module does not authenticate actors,
 * persist events, or enforce append-only storage.
 */
export function evaluateParticipantTransition({ participantId, currentState, event, sequence }) {
  const validText = (value) => typeof value === "string" && value.trim().length > 0;
  if (!validText(participantId) || !STATES.has(currentState) ||
      !event || typeof event !== "object" || Array.isArray(event) ||
      !Number.isSafeInteger(sequence) || sequence < 1) {
    return { outcome: "invalid", reason: "invalid_transition_input" };
  }

  const { eventId, type, toState, occurredAt, actorId, authorization,
    reasonCode, rotationResult, anchorUpdated } = event;

  if (!validText(eventId) || !validText(type) || !validText(toState) ||
      !validText(actorId) || !validText(reasonCode) ||
      !Number.isFinite(Date.parse(occurredAt))) {
    return { outcome: "invalid", reason: "invalid_or_incomplete_event" };
  }
  if (!STATES.has(toState) || !TRANSITIONS[currentState].has(toState)) {
    return { outcome: "rejected", reason: "transition_not_permitted",
      currentState, requestedState: toState };
  }
  if (!authorization || authorization.authenticated !== true ||
      authorization.approved !== true || !validText(authorization.approvalId) ||
      !validText(authorization.actorId) || authorization.actorId !== actorId) {
    return { outcome: "rejected", reason: "authenticated_explicit_authorization_required" };
  }
  if (currentState === "PENDING" && toState === "ACTIVE" && type !== "participant_activated") {
    return { outcome: "rejected", reason: "activation_event_required" };
  }
  if (currentState === "SUSPENDED" && toState === "ACTIVE" &&
      (type !== "participant_reactivated" || authorization.reapproval !== true)) {
    return { outcome: "rejected", reason: "explicit_reapproval_required" };
  }
  if (toState === "ROTATING" &&
      (type !== "rotation_started" || authorization.rotationApproval !== true)) {
    return { outcome: "rejected", reason: "approved_rotation_start_required" };
  }
  if (currentState === "ROTATING" && toState === "ACTIVE" &&
      (type !== "rotation_completed" || rotationResult !== "rotation_approved" ||
       anchorUpdated !== true)) {
    return { outcome: "rejected", reason: "approved_rotation_and_local_anchor_update_required" };
  }

  return {
    outcome: "accepted",
    previousState: currentState,
    state: toState,
    auditEvent: {
      sequence, eventId, participantId, type,
      fromState: currentState, toState,
      occurredAt: new Date(Date.parse(occurredAt)).toISOString(),
      actorId, approvalId: authorization.approvalId, reasonCode
    }
  };
}

export function getParticipantLifecycleTransitions() {
  return Object.fromEntries(
    Object.entries(TRANSITIONS).map(([state, next]) => [state, [...next]])
  );
}
