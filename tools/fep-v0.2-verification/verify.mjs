import { createHash } from "node:crypto";
import canonicalize from "canonicalize";
import { importJWK, compactVerify } from "jose";
import { evaluateKeyPolicy } from "../fep-v0.2-key-policy/evaluate.mjs";

function parseJsonRejectDuplicateMembers(source) {
  let i = 0;
  const ws = () => { while (/[\t\n\r ]/.test(source[i] ?? "")) i++; };
  const fail = (message) => { throw new SyntaxError(message + " at offset " + i); };
  const string = () => {
    const start = i;
    if (source[i++] !== '"') fail("expected_string");
    while (i < source.length) {
      const c = source[i++];
      if (c === '"') return JSON.parse(source.slice(start, i));
      if (c === "\\") { if (i >= source.length) fail("incomplete_escape"); i++; }
      else if (c.charCodeAt(0) < 0x20) fail("unescaped_control_character");
    }
    fail("unterminated_string");
  };
  const value = () => {
    ws();
    if (source[i] === '"') return string();
    if (source[i] === "{") {
      i++; ws(); const out = Object.create(null); const keys = new Set();
      if (source[i] === "}") { i++; return out; }
      while (true) {
        ws(); if (source[i] !== '"') fail("expected_member_name");
        const key = string();
        if (keys.has(key)) fail("duplicate_member");
        keys.add(key); ws(); if (source[i++] !== ":") fail("expected_colon");
        out[key] = value(); ws();
        if (source[i] === "}") { i++; return out; }
        if (source[i++] !== ",") fail("expected_comma");
      }
    }
    if (source[i] === "[") {
      i++; ws(); const out = [];
      if (source[i] === "]") { i++; return out; }
      while (true) {
        out.push(value()); ws();
        if (source[i] === "]") { i++; return out; }
        if (source[i++] !== ",") fail("expected_comma");
      }
    }
    const start = i;
    while (i < source.length && !/[\s,\]}]/.test(source[i])) i++;
    if (start === i) fail("expected_value");
    try { return JSON.parse(source.slice(start, i)); } catch { fail("invalid_json_value"); }
  };
  const result = value(); ws();
  if (i !== source.length) fail("trailing_content");
  return result;
}

function decodeSegment(segment, label) {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) throw new Error(label + "_invalid_base64url");
  const bytes = Buffer.from(segment, "base64url");
  if (bytes.toString("base64url") !== segment) throw new Error(label + "_noncanonical_base64url");
  return parseJsonRejectDuplicateMembers(bytes.toString("utf8"));
}

function invalid(reason) {
  return { outcome: "invalid", reason };
}

/**
 * Verify a FEP 0.2 record proof.
 * resolver must implement resolve({participantOrigin, jwksUrl, kid}).
 * now must return Unix milliseconds; defaults to Date.now.
 */
export async function verifyFepProof({
  record,
  proofJws,
  participantOrigin,
  jwksUrl,
  resolver,
  now = () => Date.now()
}) {
  if (!record || typeof record !== "object" || Array.isArray(record)) return invalid("invalid_record");
  if (typeof proofJws !== "string" || typeof resolver?.resolve !== "function") return invalid("invalid_input");
  const parts = proofJws.split(".");
  if (parts.length !== 3 || parts.some((part) => !part)) return invalid("malformed_compact_jws");

  let header;
  let claims;
  try {
    header = decodeSegment(parts[0], "protected_header");
    claims = decodeSegment(parts[1], "payload");
  } catch (error) {
    return invalid(error.message);
  }
  if (!header || header.alg !== "EdDSA" || header.typ !== "ASTER-FEP-RECORD-PROOF" || typeof header.kid !== "string") {
    return { outcome: "unsupported", reason: "unsupported_or_invalid_protected_header" };
  }

  let resolution;
  try {
    resolution = await resolver.resolve({ participantOrigin, jwksUrl, kid: header.kid });
  } catch {
    return { outcome: "unavailable", reason: "key_resolver_failed" };
  }
  if (resolution.outcome !== "found") {
    return { outcome: resolution.outcome, reason: resolution.reason ?? "key_resolution_failed" };
  }

  if (!resolution.key || resolution.key.kid !== header.kid) {
    return invalid("resolved_key_kid_mismatch");
  }

  const current = now();
  if (!Number.isFinite(current)) return invalid("invalid_clock");
  const policy = evaluateKeyPolicy({
    jwks: resolution.jwks,
    kid: header.kid,
    operation: "verify",
    now: new Date(current).toISOString(),
    fetchedAt: new Date(resolution.fetchedAt).toISOString(),
    maxAgeSeconds: 300
  });
  if (policy.outcome !== "valid") return policy;
  if (canonicalize(policy.key) !== canonicalize(resolution.key)) {
    return invalid("resolved_key_policy_mismatch");
  }

  let verified;
  try {
    const publicKey = await importJWK(resolution.key, "EdDSA");
    verified = await compactVerify(proofJws, publicKey, { algorithms: ["EdDSA"] });
  } catch {
    return invalid("jws_signature_verification_failed");
  }

  let verifiedClaims;
  try {
    verifiedClaims = parseJsonRejectDuplicateMembers(new TextDecoder().decode(verified.payload));
  } catch (error) {
    return invalid("invalid_signed_payload:" + error.message);
  }
  if (JSON.stringify(verifiedClaims) !== JSON.stringify(claims)) {
    return invalid("payload_parse_mismatch");
  }

  let canonicalRecord;
  try {
    canonicalRecord = canonicalize(record);
  } catch {
    return invalid("record_canonicalization_failed");
  }
  if (typeof canonicalRecord !== "string") return invalid("record_canonicalization_failed");
  const digest = createHash("sha256").update(Buffer.from(canonicalRecord, "utf8")).digest("base64url");

  const expected = {
    iss: participantOrigin,
    sub: record.id,
    publisher_id: record.publisher?.id,
    record_digest: digest,
    revision: record.revision,
    protocol: "aster-fep",
    protocol_version: "0.2"
  };
  for (const [claim, value] of Object.entries(expected)) {
    if (claims[claim] !== value) return invalid("claim_binding_mismatch:" + claim);
  }
  if (!Number.isInteger(claims.iat) || claims.iat < 0) return invalid("invalid_iat");
  if (verified.protectedHeader.kid !== header.kid || verified.protectedHeader.alg !== "EdDSA") {
    return invalid("protected_header_mismatch");
  }

  return {
    outcome: "valid",
    reason: "signature_key_policy_claims_and_record_digest_verified",
    participant: participantOrigin,
    kid: header.kid,
    recordId: record.id,
    revision: record.revision,
    digest
  };
}
