import { createPrivateKey, sign as signBytes, type KeyLike } from "node:crypto";
import type { SqliteSyncStore } from "./sqlite-store.js";

/** Dual-signed experimental key transition. Not part of normative FEP 0.1. */
export interface ParticipantKeyTransitionStatement {
  schema: "aster-fep-key-transition";
  version: "0.1-alpha";
  participant_id: string;
  old_key_id: string;
  new_key_id: string;
  issued_at: string;
  effective_at: string;
  reason: "scheduled_rotation" | "routine_rotation" | "key_replacement";
}

export interface SignedKeyTransition {
  statement: ParticipantKeyTransitionStatement;
  old_key_signature: string;
  new_key_signature: string;
}

export type KeyTransitionVerification =
  | { valid: true; reason: "valid"; participantId: string; oldKeyId: string; newKeyId: string }
  | { valid: false; reason: "invalid_statement" | "invalid_transition_window" | "old_key_not_found" | "old_key_not_valid_at_signing_time" | "new_key_not_found" | "new_key_revoked" | "old_signature_invalid" | "new_signature_invalid" };

const FIELDS = ["schema", "version", "participant_id", "old_key_id", "new_key_id", "issued_at", "effective_at", "reason"];

export function serializeKeyTransitionStatement(statement: ParticipantKeyTransitionStatement): string {
  if (!statement || typeof statement !== "object" || Array.isArray(statement)) throw new TypeError("key transition statement must be an object");
  const keys = Object.keys(statement);
  if (keys.length !== FIELDS.length || FIELDS.some(field => !Object.hasOwn(statement, field))) {
    throw new TypeError("key transition statement has missing or unknown fields");
  }
  if (statement.schema !== "aster-fep-key-transition" || statement.version !== "0.1-alpha") {
    throw new TypeError("unsupported key transition schema or version");
  }
  if (typeof statement.participant_id !== "string" || !statement.participant_id.trim()) throw new TypeError("participant_id must be non-empty");
  for (const [field, value] of [["old_key_id", statement.old_key_id], ["new_key_id", statement.new_key_id]] as const) {
    if (typeof value !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(value)) throw new TypeError(`${field} is invalid`);
  }
  if (statement.old_key_id === statement.new_key_id) throw new TypeError("old and new key IDs must differ");
  for (const [field, value] of [["issued_at", statement.issued_at], ["effective_at", statement.effective_at]] as const) {
    if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
      throw new TypeError(`${field} must be a canonical ISO-8601 UTC timestamp`);
    }
  }
  if (Date.parse(statement.effective_at) < Date.parse(statement.issued_at)) throw new TypeError("effective_at cannot precede issued_at");
  if (!["scheduled_rotation", "routine_rotation", "key_replacement"].includes(statement.reason)) throw new TypeError("unsupported transition reason");
  return JSON.stringify({
    schema: statement.schema, version: statement.version, participant_id: statement.participant_id,
    old_key_id: statement.old_key_id, new_key_id: statement.new_key_id,
    issued_at: statement.issued_at, effective_at: statement.effective_at, reason: statement.reason
  });
}

function signStatement(statement: ParticipantKeyTransitionStatement, privateKey: KeyLike | string): string {
  const key = typeof privateKey === "string" || Buffer.isBuffer(privateKey) ? createPrivateKey(privateKey) : privateKey;
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("only Ed25519 private keys are supported");
  return signBytes(null, Buffer.from(serializeKeyTransitionStatement(statement), "utf8"), key).toString("base64url");
}

export function createSignedKeyTransition(
  statement: ParticipantKeyTransitionStatement,
  oldPrivateKey: KeyLike | string,
  newPrivateKey: KeyLike | string
): SignedKeyTransition {
  serializeKeyTransitionStatement(statement);
  return {
    statement,
    old_key_signature: signStatement(statement, oldPrivateKey),
    new_key_signature: signStatement(statement, newPrivateKey)
  };
}

export function verifySignedKeyTransition(
  store: Pick<SqliteSyncStore, "verifyParticipantSignatureAt" | "verifyParticipantSignature">,
  transition: SignedKeyTransition
): KeyTransitionVerification {
  let payload: string;
  try {
    payload = serializeKeyTransitionStatement(transition.statement);
    if (typeof transition.old_key_signature !== "string" || typeof transition.new_key_signature !== "string") {
      return { valid: false, reason: "invalid_statement" };
    }
  } catch {
    return { valid: false, reason: "invalid_statement" };
  }
  const s = transition.statement;
  if (Date.parse(s.effective_at) < Date.parse(s.issued_at)) return { valid: false, reason: "invalid_transition_window" };
  const oldResult = store.verifyParticipantSignatureAt(s.participant_id, s.old_key_id, payload,
    transition.old_key_signature, s.issued_at);
  if (!oldResult.valid) return { valid: false, reason: oldResult.reason === "key_not_found" ? "old_key_not_found" : "old_key_not_valid_at_signing_time" };
  const newResult = store.verifyParticipantSignature(s.participant_id, s.new_key_id, payload, transition.new_key_signature);
  if (!newResult.valid) return { valid: false, reason: newResult.reason === "key_not_found" ? "new_key_not_found" :
    newResult.reason === "key_revoked" ? "new_key_revoked" : "new_signature_invalid" };
  return { valid: true, reason: "valid", participantId: s.participant_id, oldKeyId: s.old_key_id, newKeyId: s.new_key_id };
}
