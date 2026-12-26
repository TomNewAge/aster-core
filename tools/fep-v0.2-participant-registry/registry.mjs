import { evaluateParticipantTransition } from "../fep-v0.2-participant-lifecycle/lifecycle.mjs";

function validText(value) {
  return typeof value === "string" && value.trim().length > 0;
}
function canonicalOrigin(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password ||
        url.pathname !== "/" || url.search || url.hash) return null;
    return url.origin === value ? url.origin : null;
  } catch {
    return null;
  }
}
function canonicalJwksUri(origin, value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.origin === origin &&
      !url.username && !url.password && !url.search && !url.hash &&
      url.href === value ? url.href : null;
  } catch {
    return null;
  }
}

/** Create an empty in-memory registry value. Durable storage is an adapter responsibility. */
export function createParticipantRegistry() {
  return { participants: [], events: [] };
}

/**
 * Add a participant as PENDING. Only public metadata and a public-key
 * fingerprint are retained; private key material must never enter this registry.
 */
export function registerParticipant(registry, input) {
  if (!registry || !Array.isArray(registry.participants) ||
      !Array.isArray(registry.events) || !input || typeof input !== "object") {
    return { outcome: "invalid", reason: "invalid_registry_or_participant_input" };
  }
  const { participantId, origin, jwksUri, keyFingerprint, registeredAt } = input;
  const normalizedOrigin = canonicalOrigin(origin);
  if (!validText(participantId) || !normalizedOrigin ||
      !canonicalJwksUri(normalizedOrigin, jwksUri) ||
      typeof keyFingerprint !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(keyFingerprint) ||
      !Number.isFinite(Date.parse(registeredAt))) {
    return { outcome: "invalid", reason: "invalid_participant_metadata" };
  }
  if (registry.participants.some((item) => item.participantId === participantId)) {
    return { outcome: "rejected", reason: "participant_id_already_registered" };
  }
  if (registry.participants.some((item) => item.origin === normalizedOrigin)) {
    return { outcome: "rejected", reason: "participant_origin_already_registered" };
  }

  const participant = {
    participantId, origin: normalizedOrigin, jwksUri,
    keyFingerprint, state: "PENDING",
    registeredAt: new Date(Date.parse(registeredAt)).toISOString(),
    lastEventSequence: 0
  };
  return {
    outcome: "accepted",
    registry: { participants: [...registry.participants, participant], events: [...registry.events] },
    participant
  };
}

/** Apply a lifecycle event and return a new registry value without mutating input. */
export function applyParticipantEvent(registry, participantId, event) {
  if (!registry || !Array.isArray(registry.participants) ||
      !Array.isArray(registry.events) || !validText(participantId)) {
    return { outcome: "invalid", reason: "invalid_registry_or_participant_id" };
  }
  const index = registry.participants.findIndex((item) => item.participantId === participantId);
  if (index < 0) return { outcome: "rejected", reason: "participant_not_found" };
  if (!event || typeof event !== "object" || Array.isArray(event) ||
      !validText(event.eventId)) {
    return { outcome: "invalid", reason: "invalid_event" };
  }
  if (registry.events.some((item) => item.eventId === event.eventId)) {
    return { outcome: "rejected", reason: "duplicate_event_id" };
  }

  const participant = registry.participants[index];
  if (participant.state === "ROTATING" && event.toState === "ACTIVE" &&
      (typeof event.nextFingerprint !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(event.nextFingerprint))) {
    return { outcome: "rejected", reason: "valid_next_key_fingerprint_required" };
  }
  const sequence = registry.events.length + 1;
  const evaluated = evaluateParticipantTransition({
    participantId, currentState: participant.state, event, sequence
  });
  if (evaluated.outcome !== "accepted") return evaluated;

  const updatedParticipant = {
    ...participant,
    state: evaluated.state,
    lastEventSequence: sequence,
    ...(event.toState === "ACTIVE" && event.type === "rotation_completed"
      ? { keyFingerprint: event.nextFingerprint ?? participant.keyFingerprint } : {})
  };
  const participants = registry.participants.map((item, i) =>
    i === index ? updatedParticipant : item
  );
  return {
    outcome: "accepted",
    registry: {
      participants,
      events: [...registry.events, evaluated.auditEvent]
    },
    participant: updatedParticipant,
    auditEvent: evaluated.auditEvent
  };
}

export function getParticipant(registry, participantId) {
  if (!registry || !Array.isArray(registry.participants)) return null;
  const participant = registry.participants.find((item) => item.participantId === participantId);
  return participant ? { ...participant } : null;
}

export function getParticipantEvents(registry, participantId) {
  if (!registry || !Array.isArray(registry.events)) return [];
  return registry.events.filter((event) => event.participantId === participantId)
    .map((event) => ({ ...event }));
}
