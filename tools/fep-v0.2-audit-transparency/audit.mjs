import { createHash } from "node:crypto";

const GENESIS = "0".repeat(64);
const HASH_RE = /^[a-f0-9]{64}$/;

function validText(value) {
  return typeof value === "string" && value.trim().length > 0;
}
function canonicalize(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non_finite_number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
  if (value && typeof value === "object") {
    if (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null) {
      throw new Error("unsupported_object_type");
    }
    const keys = Object.keys(value).sort();
    return "{" + keys.map((key) => JSON.stringify(key) + ":" + canonicalize(value[key])).join(",") + "}";
  }
  throw new Error("unsupported_value_type");
}
function digest(value) {
  return createHash("sha256").update(canonicalize(value), "utf8").digest("hex");
}
function validateAuditEvent(event) {
  if (!event || typeof event !== "object" || Array.isArray(event) ||
      !validText(event.eventId) || !validText(event.participantId) ||
      !validText(event.type) || !validText(event.fromState) ||
      !validText(event.toState) || !validText(event.actorId) ||
      !validText(event.approvalId) || !validText(event.reasonCode) ||
      !Number.isFinite(Date.parse(event.occurredAt))) return false;
  return true;
}

/** Create an empty, in-memory SHA-256 hash-chained audit log. */
export function createAuditLog() {
  return { version: 1, algorithm: "sha-256", entries: [], headHash: GENESIS };
}

/** Append one normalized governance/lifecycle event and return a new log snapshot. */
export function appendAuditEvent(log, event) {
  if (!log || log.version !== 1 || log.algorithm !== "sha-256" ||
      !Array.isArray(log.entries) || !HASH_RE.test(log.headHash)) {
    return { outcome: "invalid", reason: "invalid_audit_log" };
  }
  if (!validateAuditEvent(event)) {
    return { outcome: "invalid", reason: "invalid_audit_event" };
  }
  if (log.entries.some((entry) => entry.event?.eventId === event.eventId)) {
    return { outcome: "rejected", reason: "duplicate_event_id" };
  }
  const sequence = log.entries.length + 1;
  const normalizedEvent = {
    sequence,
    eventId: event.eventId,
    participantId: event.participantId,
    type: event.type,
    fromState: event.fromState,
    toState: event.toState,
    occurredAt: new Date(Date.parse(event.occurredAt)).toISOString(),
    actorId: event.actorId,
    approvalId: event.approvalId,
    reasonCode: event.reasonCode
  };
  const entryBody = { sequence, previousHash: log.headHash, event: normalizedEvent };
  const entryHash = digest(entryBody);
  const entry = { ...entryBody, entryHash };
  return {
    outcome: "accepted",
    log: { version: 1, algorithm: "sha-256",
      entries: [...log.entries, entry], headHash: entryHash },
    entry
  };
}

/** Verify sequence, links, event shape, and every entry hash from genesis. */
export function verifyAuditLog(log) {
  if (!log || log.version !== 1 || log.algorithm !== "sha-256" ||
      !Array.isArray(log.entries) || typeof log.headHash !== "string") {
    return { outcome: "invalid", reason: "invalid_audit_log" };
  }
  let previousHash = GENESIS;
  const seen = new Set();
  for (let index = 0; index < log.entries.length; index += 1) {
    const entry = log.entries[index];
    const expectedSequence = index + 1;
    if (!entry || entry.sequence !== expectedSequence ||
        entry.previousHash !== previousHash || !validateAuditEvent(entry.event) ||
        entry.event.sequence !== expectedSequence ||
        seen.has(entry.event.eventId)) {
      return { outcome: "invalid", reason: "audit_chain_structure_invalid",
        failedSequence: expectedSequence };
    }
    let expectedHash;
    try {
      expectedHash = digest({ sequence: entry.sequence,
        previousHash: entry.previousHash, event: entry.event });
    } catch {
      return { outcome: "invalid", reason: "audit_entry_not_canonical",
        failedSequence: expectedSequence };
    }
    if (entry.entryHash !== expectedHash) {
      return { outcome: "invalid", reason: "audit_entry_hash_mismatch",
        failedSequence: expectedSequence };
    }
    seen.add(entry.event.eventId);
    previousHash = entry.entryHash;
  }
  if (log.headHash !== previousHash) {
    return { outcome: "invalid", reason: "audit_head_hash_mismatch" };
  }
  return { outcome: "valid", entryCount: log.entries.length, headHash: previousHash };
}

/**
 * Build a deterministic checkpoint descriptor. It is not signed or externally
 * witnessed; independent publication is required to detect whole-log rollback.
 */
export function createTransparencyCheckpoint(log, createdAt) {
  const verification = verifyAuditLog(log);
  if (verification.outcome !== "valid" || !Number.isFinite(Date.parse(createdAt))) {
    return { outcome: "invalid", reason: "valid_log_and_timestamp_required" };
  }
  const checkpoint = {
    version: 1,
    algorithm: "sha-256",
    entryCount: verification.entryCount,
    headHash: verification.headHash,
    createdAt: new Date(Date.parse(createdAt)).toISOString()
  };
  return { outcome: "accepted", checkpoint,
    checkpointHash: digest(checkpoint) };
}
