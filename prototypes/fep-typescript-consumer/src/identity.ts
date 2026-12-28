import { createPrivateKey, sign as signBytes, type KeyLike } from "node:crypto";
import type { SqliteSyncStore } from "./sqlite-store.js";

/**
 * Experimental local identity-binding statement. This format is not part of
 * normative FEP 0.1 and makes no claim about legal or organizational identity.
 */
export interface ParticipantIdentityStatement {
  schema: "aster-fep-participant-identity";
  version: "0.1-alpha";
  participant_id: string;
  key_id: string;
  issued_at: string;
  expires_at: string;
}

export type IdentityVerificationResult =
  | { valid: true; reason: "valid"; participantId: string; keyId: string }
  | { valid: false; reason: "invalid_statement" | "not_yet_valid" | "expired" | "key_not_found" | "key_revoked" | "invalid_signature" };

/**
 * Serialize a strictly shaped statement in a fixed property order. This is a
 * package-local alpha encoding, not RFC 8785/JCS or a protocol-wide canonical
 * JSON standard. Signatures cover the resulting UTF-8 bytes exactly.
 */
export function serializeParticipantIdentityStatement(statement: ParticipantIdentityStatement): string {
  if (!statement || typeof statement !== "object" || Array.isArray(statement)) {
    throw new TypeError("identity statement must be an object");
  }
  const keys = Object.keys(statement);
  const expected = ["schema", "version", "participant_id", "key_id", "issued_at", "expires_at"];
  if (keys.length !== expected.length || expected.some(key => !Object.hasOwn(statement, key))) {
    throw new TypeError("identity statement has missing or unknown fields");
  }
  if (statement.schema !== "aster-fep-participant-identity" || statement.version !== "0.1-alpha") {
    throw new TypeError("unsupported identity statement schema or version");
  }
  if (typeof statement.participant_id !== "string" || !statement.participant_id.trim()) {
    throw new TypeError("participant_id must be a non-empty string");
  }
  if (typeof statement.key_id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(statement.key_id)) {
    throw new TypeError("key_id must be 1-128 safe identifier characters");
  }
  for (const [field, value] of [["issued_at", statement.issued_at], ["expires_at", statement.expires_at]] as const) {
    if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
      throw new TypeError(`${field} must be a canonical ISO-8601 UTC timestamp`);
    }
  }
  if (Date.parse(statement.expires_at) <= Date.parse(statement.issued_at)) {
    throw new TypeError("expires_at must be later than issued_at");
  }
  return JSON.stringify({
    schema: statement.schema,
    version: statement.version,
    participant_id: statement.participant_id,
    key_id: statement.key_id,
    issued_at: statement.issued_at,
    expires_at: statement.expires_at
  });
}

export function signParticipantIdentityStatement(
  statement: ParticipantIdentityStatement,
  privateKey: KeyLike | string
): string {
  const key = typeof privateKey === "string" || Buffer.isBuffer(privateKey) ? createPrivateKey(privateKey) : privateKey;
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("only Ed25519 private keys are supported");
  return signBytes(null, Buffer.from(serializeParticipantIdentityStatement(statement), "utf8"), key).toString("base64url");
}

export function verifyParticipantIdentityStatement(
  store: Pick<SqliteSyncStore, "verifyParticipantSignature">,
  statement: ParticipantIdentityStatement,
  signatureBase64Url: string,
  now = new Date()
): IdentityVerificationResult {
  let payload: string;
  try {
    payload = serializeParticipantIdentityStatement(statement);
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) return { valid: false, reason: "invalid_statement" };
  } catch {
    return { valid: false, reason: "invalid_statement" };
  }
  if (now.getTime() < Date.parse(statement.issued_at)) return { valid: false, reason: "not_yet_valid" };
  if (now.getTime() >= Date.parse(statement.expires_at)) return { valid: false, reason: "expired" };
  const result = store.verifyParticipantSignature(statement.participant_id, statement.key_id, payload, signatureBase64Url);
  return result.valid === true
    ? { valid: true, reason: "valid", participantId: statement.participant_id, keyId: statement.key_id }
    : { valid: false, reason: result.reason === "valid" ? "invalid_signature" : result.reason };
}
