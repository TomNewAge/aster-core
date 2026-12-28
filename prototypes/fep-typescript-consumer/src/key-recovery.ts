import { createHash, createPrivateKey, createPublicKey, sign as signBytes, verify as verifyBytes, type KeyLike } from "node:crypto";

/**
 * Experimental threshold-authorized recovery for a lost/compromised participant
 * key. Recovery authorities are provisioned out-of-band by local policy.
 */
export interface RecoveryAuthority { authority_id: string; public_key_pem: string }
export interface RecoveryPolicy { threshold: number; authorities: RecoveryAuthority[] }
export interface KeyRecoveryStatement {
  schema: "aster-fep-key-recovery";
  version: "0.1-alpha";
  participant_id: string;
  policy_version: string;
  old_key_id: string;
  new_key_id: string;
  new_public_key_sha256: string;
  issued_at: string;
  effective_at: string;
  expires_at: string;
  reason: "lost_key" | "suspected_compromise" | "unavailable_signer";
}
export interface RecoveryAuthoritySignature { authority_id: string; signature: string }
export interface SignedKeyRecovery {
  statement: KeyRecoveryStatement;
  new_key_proof: string;
  authority_signatures: RecoveryAuthoritySignature[];
}
export type RecoveryVerification =
  | { valid: true; reason: "valid"; participantId: string; oldKeyId: string; newKeyId: string; validAuthorityCount: number; threshold: number }
  | { valid: false; reason: "invalid_statement" | "invalid_policy" | "not_yet_valid" | "not_yet_effective" | "expired" | "key_digest_mismatch" | "new_key_proof_invalid" | "insufficient_authorities" };

const FIELDS = ["schema","version","participant_id","policy_version","old_key_id","new_key_id","new_public_key_sha256","issued_at","effective_at","expires_at","reason"];
function canonicalTime(field: string, value: unknown): asserts value is string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) || new Date(value).toISOString() !== value) {
    throw new TypeError(field + " must be a canonical ISO-8601 UTC timestamp");
  }
}
function ed25519PublicKey(pem: string) {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("only Ed25519 public keys are supported");
  return key;
}
export function digestRecoveryPublicKey(publicKeyPem: string): string {
  const der = ed25519PublicKey(publicKeyPem).export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex");
}
export function serializeKeyRecoveryStatement(s: KeyRecoveryStatement): string {
  if (!s || typeof s !== "object" || Array.isArray(s)) throw new TypeError("recovery statement must be an object");
  if (Object.keys(s).length !== FIELDS.length || FIELDS.some(f => !Object.hasOwn(s, f))) throw new TypeError("recovery statement has missing or unknown fields");
  if (s.schema !== "aster-fep-key-recovery" || s.version !== "0.1-alpha") throw new TypeError("unsupported recovery schema or version");
  if (typeof s.participant_id !== "string" || !s.participant_id.trim()) throw new TypeError("participant_id must be non-empty");
  if (typeof s.policy_version !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(s.policy_version)) throw new TypeError("policy_version is invalid");
  for (const [field,value] of [["old_key_id",s.old_key_id],["new_key_id",s.new_key_id]] as const) {
    if (typeof value !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(value)) throw new TypeError(field + " is invalid");
  }
  if (s.old_key_id === s.new_key_id) throw new TypeError("old and new key IDs must differ");
  if (typeof s.new_public_key_sha256 !== "string" || !/^[a-f0-9]{64}$/.test(s.new_public_key_sha256)) throw new TypeError("new_public_key_sha256 must be a SHA-256 hex digest");
  canonicalTime("issued_at",s.issued_at); canonicalTime("effective_at",s.effective_at); canonicalTime("expires_at",s.expires_at);
  if (Date.parse(s.effective_at) < Date.parse(s.issued_at) || Date.parse(s.expires_at) <= Date.parse(s.issued_at)) throw new TypeError("invalid recovery time window");
  if (!["lost_key","suspected_compromise","unavailable_signer"].includes(s.reason)) throw new TypeError("unsupported recovery reason");
  return JSON.stringify({schema:s.schema,version:s.version,participant_id:s.participant_id,policy_version:s.policy_version,old_key_id:s.old_key_id,new_key_id:s.new_key_id,
    new_public_key_sha256:s.new_public_key_sha256,issued_at:s.issued_at,effective_at:s.effective_at,expires_at:s.expires_at,reason:s.reason});
}
export function signKeyRecoveryStatement(statement: KeyRecoveryStatement, newPrivateKey: KeyLike | string,
  authorityPrivateKeys: Array<{authority_id:string; private_key:KeyLike|string}>): SignedKeyRecovery {
  const payload = Buffer.from(serializeKeyRecoveryStatement(statement),"utf8");
  const newKey = typeof newPrivateKey === "string" || Buffer.isBuffer(newPrivateKey) ? createPrivateKey(newPrivateKey) : newPrivateKey;
  if (newKey.asymmetricKeyType !== "ed25519") throw new TypeError("new key must be Ed25519");
  const seen = new Set<string>();
  const authority_signatures = authorityPrivateKeys.map(item => {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(item.authority_id) || seen.has(item.authority_id)) throw new TypeError("authority IDs must be unique safe identifiers");
    seen.add(item.authority_id);
    const key = typeof item.private_key === "string" || Buffer.isBuffer(item.private_key) ? createPrivateKey(item.private_key) : item.private_key;
    if (key.asymmetricKeyType !== "ed25519") throw new TypeError("recovery authority keys must be Ed25519");
    return {authority_id:item.authority_id,signature:signBytes(null,payload,key).toString("base64url")};
  });
  return {statement,new_key_proof:signBytes(null,payload,newKey).toString("base64url"),authority_signatures};
}
export function verifyKeyRecovery(recovery: SignedKeyRecovery, newPublicKeyPem: string, policy: RecoveryPolicy,
  now = new Date()): RecoveryVerification {
  let payload: Buffer, newKey: ReturnType<typeof ed25519PublicKey>;
  try {
    payload = Buffer.from(serializeKeyRecoveryStatement(recovery.statement),"utf8");
    newKey = ed25519PublicKey(newPublicKeyPem);
    if (!(now instanceof Date) || !Number.isFinite(now.getTime())) return {valid:false,reason:"invalid_statement"};
    if (!Number.isInteger(policy.threshold) || policy.threshold < 1 || !Array.isArray(policy.authorities) ||
      policy.threshold > policy.authorities.length) return {valid:false,reason:"invalid_policy"};
    const ids = new Set<string>();
    for (const authority of policy.authorities) {
      if (!/^[A-Za-z0-9._:-]{1,128}$/.test(authority.authority_id) || ids.has(authority.authority_id)) return {valid:false,reason:"invalid_policy"};
      ids.add(authority.authority_id); ed25519PublicKey(authority.public_key_pem);
    }
    if (!Array.isArray(recovery.authority_signatures) || typeof recovery.new_key_proof !== "string") return {valid:false,reason:"invalid_statement"};
  } catch { return {valid:false,reason:"invalid_statement"}; }
  const s = recovery.statement;
  if (now.getTime() < Date.parse(s.issued_at)) return {valid:false,reason:"not_yet_valid"};
  if (now.getTime() >= Date.parse(s.expires_at)) return {valid:false,reason:"expired"};
  if (now.getTime() < Date.parse(s.effective_at)) return {valid:false,reason:"not_yet_effective"};
  if (digestRecoveryPublicKey(newPublicKeyPem) !== s.new_public_key_sha256) return {valid:false,reason:"key_digest_mismatch"};
  const validProof = verifyBytes(null,payload,newKey,Buffer.from(recovery.new_key_proof,"base64url"));
  if (!validProof) return {valid:false,reason:"new_key_proof_invalid"};
  const authorityMap = new Map(policy.authorities.map(a => [a.authority_id,a.public_key_pem]));
  const counted = new Set<string>();
  for (const item of recovery.authority_signatures) {
    if (counted.has(item.authority_id)) continue;
    const pem = authorityMap.get(item.authority_id);
    if (!pem || typeof item.signature !== "string" || !/^[A-Za-z0-9_-]+$/.test(item.signature)) continue;
    try { if (verifyBytes(null,payload,ed25519PublicKey(pem),Buffer.from(item.signature,"base64url"))) counted.add(item.authority_id); } catch { /* invalid signature is not counted */ }
  }
  if (counted.size < policy.threshold) return {valid:false,reason:"insufficient_authorities"};
  return {valid:true,reason:"valid",participantId:s.participant_id,oldKeyId:s.old_key_id,newKeyId:s.new_key_id,
    validAuthorityCount:counted.size,threshold:policy.threshold};
}

/** Re-verify the complete evidence at application time, then apply atomically. */
export function applyVerifiedKeyRecovery(
  store: { applyRecoveredParticipantKey(recoveryId:string,participantId:string,oldKeyId:string,newKeyId:string,
    newPublicKeyPem:string,statementSha256:string,effectiveAt:string,reason:string):{applied:boolean;recoveryId:string} },
  recovery: SignedKeyRecovery,
  newPublicKeyPem: string,
  policy: RecoveryPolicy,
  now = new Date()
): { applied: boolean; recoveryId: string } {
  const verification = verifyKeyRecovery(recovery,newPublicKeyPem,policy,now);
  if (!verification.valid) throw new Error("key recovery verification failed: "+verification.reason);
  const payload = serializeKeyRecoveryStatement(recovery.statement);
  const statementSha256 = createHash("sha256").update(payload,"utf8").digest("hex");
  const recoveryId = createHash("sha256").update("ASTER-FEP-RECOVERY\\0"+payload,"utf8").digest("hex");
  return store.applyRecoveredParticipantKey(recoveryId,recovery.statement.participant_id,recovery.statement.old_key_id,
    recovery.statement.new_key_id,newPublicKeyPem,statementSha256,recovery.statement.effective_at,recovery.statement.reason);
}

/** Resolve the immutable participant policy snapshot referenced by the statement. */
export function verifyKeyRecoveryFromRegistry(
  store: { getRecoveryPolicy(participantId:string,policyVersion:string): RecoveryPolicy | null },
  recovery: SignedKeyRecovery,
  newPublicKeyPem: string,
  now = new Date()
): RecoveryVerification {
  const policy = store.getRecoveryPolicy(recovery.statement.participant_id,recovery.statement.policy_version);
  if (!policy) return {valid:false,reason:"invalid_policy"};
  return verifyKeyRecovery(recovery,newPublicKeyPem,policy,now);
}

/** Verify and apply using the immutable policy version named in the signed statement. */
export function applyKeyRecoveryFromRegistry(
  store: {
    getRecoveryPolicy(participantId:string,policyVersion:string): RecoveryPolicy | null;
    applyRecoveredParticipantKey(recoveryId:string,participantId:string,oldKeyId:string,newKeyId:string,
      newPublicKeyPem:string,statementSha256:string,effectiveAt:string,reason:string):{applied:boolean;recoveryId:string};
  },
  recovery: SignedKeyRecovery,
  newPublicKeyPem: string,
  now = new Date()
): { applied: boolean; recoveryId: string } {
  const policy = store.getRecoveryPolicy(recovery.statement.participant_id,recovery.statement.policy_version);
  if (!policy) throw new Error("referenced recovery policy version does not exist");
  return applyVerifiedKeyRecovery(store,recovery,newPublicKeyPem,policy,now);
}
