import { createHash, createPrivateKey, sign as signBytes, type KeyLike } from "node:crypto";
import type { HumanityRecord } from "./client.js";
import type { SqliteSyncStore } from "./sqlite-store.js";

/**
 * Experimental signed-record envelope. This is not part of normative FEP 0.1.
 * It signs a package-local digest of the exact JSON.stringify(record) bytes.
 */
export interface SignedRecordEnvelope {
  schema: "aster-fep-signed-record";
  version: "0.1-alpha";
  participant_id: string;
  key_id: string;
  record_id: string;
  record_revision: number;
  record_sha256: string;
  issued_at: string;
  expires_at: string;
}

export type SignedRecordVerificationResult =
  | { valid: true; reason: "valid"; participantId: string; keyId: string; recordId: string; recordRevision: number }
  | { valid: false; reason: "invalid_envelope" | "record_mismatch" | "digest_mismatch" | "not_yet_valid" | "expired" | "key_not_found" | "key_revoked" | "invalid_signature" };

const FIELDS = ["schema", "version", "participant_id", "key_id", "record_id", "record_revision", "record_sha256", "issued_at", "expires_at"];

export function digestFepRecord(record: HumanityRecord): string {
  if (!record || typeof record !== "object" || Array.isArray(record)) throw new TypeError("record must be an object");
  return createHash("sha256").update(JSON.stringify(record), "utf8").digest("hex");
}

export function serializeSignedRecordEnvelope(envelope: SignedRecordEnvelope): string {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) throw new TypeError("signed record envelope must be an object");
  const keys = Object.keys(envelope);
  if (keys.length !== FIELDS.length || FIELDS.some(field => !Object.hasOwn(envelope, field))) {
    throw new TypeError("signed record envelope has missing or unknown fields");
  }
  if (envelope.schema !== "aster-fep-signed-record" || envelope.version !== "0.1-alpha") {
    throw new TypeError("unsupported signed record envelope schema or version");
  }
  if (typeof envelope.participant_id !== "string" || !envelope.participant_id.trim() ||
      typeof envelope.record_id !== "string" || !envelope.record_id.trim()) {
    throw new TypeError("participant_id and record_id must be non-empty strings");
  }
  if (typeof envelope.key_id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(envelope.key_id)) {
    throw new TypeError("key_id must be 1-128 safe identifier characters");
  }
  if (!Number.isSafeInteger(envelope.record_revision) || envelope.record_revision < 1) {
    throw new TypeError("record_revision must be a positive safe integer");
  }
  if (typeof envelope.record_sha256 !== "string" || !/^[a-f0-9]{64}$/.test(envelope.record_sha256)) {
    throw new TypeError("record_sha256 must be a lowercase SHA-256 hex digest");
  }
  for (const [field, value] of [["issued_at", envelope.issued_at], ["expires_at", envelope.expires_at]] as const) {
    if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
      throw new TypeError(`${field} must be a canonical ISO-8601 UTC timestamp`);
    }
  }
  if (Date.parse(envelope.expires_at) <= Date.parse(envelope.issued_at)) throw new TypeError("expires_at must be later than issued_at");
  return JSON.stringify({
    schema: envelope.schema,
    version: envelope.version,
    participant_id: envelope.participant_id,
    key_id: envelope.key_id,
    record_id: envelope.record_id,
    record_revision: envelope.record_revision,
    record_sha256: envelope.record_sha256,
    issued_at: envelope.issued_at,
    expires_at: envelope.expires_at
  });
}

export function createSignedRecordEnvelope(
  record: HumanityRecord,
  keyId: string,
  issuedAt: string,
  expiresAt: string
): SignedRecordEnvelope {
  const envelope: SignedRecordEnvelope = {
    schema: "aster-fep-signed-record",
    version: "0.1-alpha",
    participant_id: record.publisher.id,
    key_id: keyId,
    record_id: record.id,
    record_revision: record.revision ?? 1,
    record_sha256: digestFepRecord(record),
    issued_at: issuedAt,
    expires_at: expiresAt
  };
  serializeSignedRecordEnvelope(envelope);
  return envelope;
}

export function signRecordEnvelope(envelope: SignedRecordEnvelope, privateKey: KeyLike | string): string {
  const key = typeof privateKey === "string" || Buffer.isBuffer(privateKey) ? createPrivateKey(privateKey) : privateKey;
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("only Ed25519 private keys are supported");
  return signBytes(null, Buffer.from(serializeSignedRecordEnvelope(envelope), "utf8"), key).toString("base64url");
}

export function verifySignedRecord(
  store: Pick<SqliteSyncStore, "verifyParticipantSignature">,
  record: HumanityRecord,
  envelope: SignedRecordEnvelope,
  signatureBase64Url: string,
  now = new Date()
): SignedRecordVerificationResult {
  let payload: string;
  try {
    payload = serializeSignedRecordEnvelope(envelope);
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) return { valid: false, reason: "invalid_envelope" };
  } catch {
    return { valid: false, reason: "invalid_envelope" };
  }
  if (envelope.participant_id !== record.publisher?.id || envelope.record_id !== record.id ||
      envelope.record_revision !== (record.revision ?? 1)) return { valid: false, reason: "record_mismatch" };
  if (digestFepRecord(record) !== envelope.record_sha256) return { valid: false, reason: "digest_mismatch" };
  if (now.getTime() < Date.parse(envelope.issued_at)) return { valid: false, reason: "not_yet_valid" };
  if (now.getTime() >= Date.parse(envelope.expires_at)) return { valid: false, reason: "expired" };
  const result = store.verifyParticipantSignature(envelope.participant_id, envelope.key_id, payload, signatureBase64Url);
  return result.valid === true
    ? { valid: true, reason: "valid", participantId: envelope.participant_id, keyId: envelope.key_id,
        recordId: envelope.record_id, recordRevision: envelope.record_revision }
    : { valid: false, reason: result.reason === "valid" ? "invalid_signature" : result.reason };
}
