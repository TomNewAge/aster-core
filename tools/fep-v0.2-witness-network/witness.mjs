import { sign, verify, createPublicKey } from "node:crypto";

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
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) throw new Error("unsupported_object_type");
    return "{" + Object.keys(value).sort()
      .map((key) => JSON.stringify(key) + ":" + canonicalize(value[key])).join(",") + "}";
  }
  throw new Error("unsupported_value_type");
}
function statementPayload(statement) {
  return {
    version: 1,
    algorithm: "Ed25519",
    witnessId: statement.witnessId,
    logId: statement.logId,
    checkpointHash: statement.checkpointHash,
    entryCount: statement.entryCount,
    headHash: statement.headHash,
    checkpointCreatedAt: statement.checkpointCreatedAt,
    observedAt: statement.observedAt
  };
}

/**
 * Sign an observation using the witness's own Ed25519 private key.
 * Witness key ownership and authorization must be established out of band.
 */
export function createWitnessStatement({ witnessId, logId, checkpoint,
  privateKeyPem, observedAt }) {
  if (!validText(witnessId) || !validText(logId) ||
      !checkpoint || typeof checkpoint !== "object" ||
      checkpoint.version !== 1 || checkpoint.algorithm !== "sha-256" ||
      !Number.isSafeInteger(checkpoint.entryCount) || checkpoint.entryCount < 0 ||
      !/^[a-f0-9]{64}$/.test(checkpoint.headHash ?? "") ||
      !/^[a-f0-9]{64}$/.test(checkpoint.checkpointHash ?? "") ||
      !Number.isFinite(Date.parse(checkpoint.createdAt)) ||
      !Number.isFinite(Date.parse(observedAt)) || !validText(privateKeyPem)) {
    return { outcome: "invalid", reason: "invalid_witness_statement_input" };
  }
  try {
    const unsigned = {
      version: 1, algorithm: "Ed25519", witnessId, logId,
      checkpointHash: checkpoint.checkpointHash,
      entryCount: checkpoint.entryCount,
      headHash: checkpoint.headHash,
      checkpointCreatedAt: new Date(Date.parse(checkpoint.createdAt)).toISOString(),
      observedAt: new Date(Date.parse(observedAt)).toISOString()
    };
    const signature = sign(null, Buffer.from(canonicalize(unsigned)), privateKeyPem)
      .toString("base64url");
    return { outcome: "accepted", statement: { ...unsigned, signature } };
  } catch {
    return { outcome: "invalid", reason: "witness_signature_creation_failed" };
  }
}

/** Verify an observation against a locally trusted witness public-key directory. */
export function verifyWitnessStatement(statement, trustedWitnessKeys) {
  if (!statement || typeof statement !== "object" ||
      statement.version !== 1 || statement.algorithm !== "Ed25519" ||
      !validText(statement.witnessId) || !validText(statement.logId) ||
      !/^[a-f0-9]{64}$/.test(statement.checkpointHash ?? "") ||
      !/^[a-f0-9]{64}$/.test(statement.headHash ?? "") ||
      !Number.isSafeInteger(statement.entryCount) || statement.entryCount < 0 ||
      !Number.isFinite(Date.parse(statement.checkpointCreatedAt)) ||
      !Number.isFinite(Date.parse(statement.observedAt)) ||
      !validText(statement.signature) || !trustedWitnessKeys ||
      typeof trustedWitnessKeys !== "object") {
    return { outcome: "invalid", reason: "invalid_witness_statement" };
  }
  const publicKeyPem = trustedWitnessKeys[statement.witnessId];
  if (!validText(publicKeyPem)) {
    return { outcome: "unknown_witness", reason: "witness_not_in_local_trust_directory" };
  }
  try {
    const signature = Buffer.from(statement.signature, "base64url");
    if (signature.toString("base64url") !== statement.signature) {
      return { outcome: "invalid", reason: "noncanonical_signature_encoding" };
    }
    const ok = verify(null, Buffer.from(canonicalize(statementPayload(statement))),
      createPublicKey(publicKeyPem), signature);
    return ok
      ? { outcome: "valid", witnessId: statement.witnessId,
          logId: statement.logId, entryCount: statement.entryCount, headHash: statement.headHash }
      : { outcome: "invalid", reason: "witness_signature_mismatch" };
  } catch {
    return { outcome: "invalid", reason: "witness_signature_verification_failed" };
  }
}

/**
 * Compare independently signed observations. A conflict is reported when
 * valid witnesses attest different heads for the same log and entry count.
 */
export function compareWitnessStatements(statements, trustedWitnessKeys) {
  if (!Array.isArray(statements) || !trustedWitnessKeys ||
      typeof trustedWitnessKeys !== "object") {
    return { outcome: "invalid", reason: "invalid_comparison_input" };
  }
  const valid = [];
  const rejected = [];
  for (const statement of statements) {
    const result = verifyWitnessStatement(statement, trustedWitnessKeys);
    if (result.outcome === "valid") valid.push({ statement, result });
    else rejected.push({ witnessId: statement?.witnessId ?? null, outcome: result.outcome,
      reason: result.reason });
  }
  const groups = new Map();
  for (const item of valid) {
    const key = item.statement.logId + ":" + item.statement.entryCount;
    const heads = groups.get(key) ?? new Map();
    const ids = heads.get(item.statement.headHash) ?? [];
    ids.push(item.statement.witnessId);
    heads.set(item.statement.headHash, ids);
    groups.set(key, heads);
  }
  const conflicts = [];
  for (const [scope, heads] of groups) {
    if (heads.size > 1) {
      conflicts.push({
        scope,
        competingHeads: [...heads.entries()].map(([headHash, witnesses]) => ({
          headHash, witnesses
        }))
      });
    }
  }
  return {
    outcome: conflicts.length ? "conflict" : "consistent",
    validStatementCount: valid.length,
    rejectedStatementCount: rejected.length,
    conflicts,
    rejected
  };
}
