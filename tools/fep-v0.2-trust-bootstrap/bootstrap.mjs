import { createHash } from "node:crypto";

const SHA256 = "sha-256";

export function ed25519JwkFingerprint(jwk) {
  if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) {
    throw new Error("invalid_jwk");
  }
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" ||
      typeof jwk.x !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(jwk.x) ||
      Object.hasOwn(jwk, "d")) {
    throw new Error("unsupported_or_invalid_public_jwk");
  }

  // RFC 7638 JWK thumbprint input for an OKP key: required members only,
  // in lexicographic member-name order.
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  return createHash("sha256").update(canonical, "utf8").digest("base64url");
}

function parseHttpsOrigin(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password ||
        url.pathname !== "/" || url.search || url.hash) return null;
    return url.origin;
  } catch {
    return null;
  }
}

function sameOriginJwksUri(origin, value) {
  try {
    const url = new URL(value, origin);
    return url.protocol === "https:" && url.origin === origin &&
      !url.username && !url.password && !url.search && !url.hash ? url.href : null;
  } catch {
    return null;
  }
}

/**
 * Evaluate a local participant trust anchor.
 * This is a pure local policy check: it does not fetch JWKS, authenticate an
 * organisation, verify a signature, or establish legal identity.
 */
export function evaluateParticipantTrust({
  trustAnchors,
  participantId,
  participantOrigin,
  jwksUri,
  jwk
}) {
  if (!Array.isArray(trustAnchors) || typeof participantId !== "string" ||
      !participantId || typeof participantOrigin !== "string" ||
      typeof jwksUri !== "string") {
    return { outcome: "invalid", reason: "invalid_bootstrap_input" };
  }

  const origin = parseHttpsOrigin(participantOrigin);
  if (!origin || origin !== participantOrigin) {
    return { outcome: "invalid", reason: "invalid_or_noncanonical_participant_origin" };
  }
  const normalizedJwksUri = sameOriginJwksUri(origin, jwksUri);
  if (!normalizedJwksUri || normalizedJwksUri !== jwksUri) {
    return { outcome: "invalid", reason: "jwks_uri_must_be_canonical_same_origin_https" };
  }

  const matches = trustAnchors.filter((entry) => entry?.participant_id === participantId);
  if (matches.length > 1) return { outcome: "invalid", reason: "duplicate_participant_trust_anchor" };
  if (matches.length === 0) return { outcome: "unknown_participant", reason: "trust_anchor_not_found" };

  const anchor = matches[0];
  if (anchor.status !== "active" && anchor.status !== "suspended") {
    return { outcome: "unsupported", reason: "unknown_trust_anchor_status" };
  }
  if (anchor.status === "suspended") {
    return { outcome: "suspended", reason: "participant_trust_anchor_suspended" };
  }
  if (anchor.origin !== origin) {
    return { outcome: "invalid", reason: "participant_origin_mismatch" };
  }
  if (anchor.jwks_uri !== normalizedJwksUri) {
    return { outcome: "invalid", reason: "jwks_uri_mismatch" };
  }
  if (anchor.fingerprint_algorithm !== SHA256 ||
      typeof anchor.key_fingerprint !== "string" ||
      !/^[A-Za-z0-9_-]{43}$/.test(anchor.key_fingerprint)) {
    return { outcome: "invalid", reason: "invalid_trust_anchor_fingerprint" };
  }

  let fingerprint;
  try {
    fingerprint = ed25519JwkFingerprint(jwk);
  } catch (error) {
    return { outcome: "invalid", reason: error.message };
  }
  if (fingerprint !== anchor.key_fingerprint) {
    return { outcome: "key_mismatch", reason: "public_key_fingerprint_mismatch" };
  }

  return {
    outcome: "trusted",
    reason: "local_trust_anchor_and_public_key_fingerprint_match",
    participantId,
    origin,
    jwksUri: normalizedJwksUri,
    fingerprint
  };
}


/**
 * Evaluate an explicitly provisioned local key-rotation approval.
 * This function does not authenticate the approver or mutate the trust anchor.
 * The approval record must already have been authenticated and installed by
 * the participant's independent local governance process.
 */
export function evaluateApprovedKeyRotation({
  anchor,
  participantId,
  participantOrigin,
  jwksUri,
  currentJwk,
  proposedJwk,
  approval,
  now = Date.now()
}) {
  if (!anchor || !approval || typeof participantId !== "string" ||
      typeof participantOrigin !== "string" || typeof jwksUri !== "string" ||
      !Number.isFinite(now)) {
    return { outcome: "invalid", reason: "invalid_rotation_input" };
  }
  if (anchor.status !== "active") {
    return { outcome: anchor.status === "suspended" ? "suspended" : "invalid",
      reason: anchor.status === "suspended" ? "participant_trust_anchor_suspended" : "anchor_not_active" };
  }
  const origin = parseHttpsOrigin(participantOrigin);
  const normalizedJwksUri = origin && sameOriginJwksUri(origin, jwksUri);
  if (!origin || origin !== participantOrigin || !normalizedJwksUri ||
      normalizedJwksUri !== jwksUri || anchor.participant_id !== participantId ||
      anchor.origin !== origin || anchor.jwks_uri !== normalizedJwksUri) {
    return { outcome: "invalid", reason: "rotation_participant_binding_mismatch" };
  }
  if (anchor.fingerprint_algorithm !== SHA256 ||
      typeof anchor.key_fingerprint !== "string") {
    return { outcome: "invalid", reason: "invalid_current_trust_anchor" };
  }
  let currentFingerprint;
  let proposedFingerprint;
  try {
    currentFingerprint = ed25519JwkFingerprint(currentJwk);
    proposedFingerprint = ed25519JwkFingerprint(proposedJwk);
  } catch (error) {
    return { outcome: "invalid", reason: error.message };
  }
  if (currentFingerprint !== anchor.key_fingerprint) {
    return { outcome: "key_mismatch", reason: "current_key_does_not_match_anchor" };
  }
  if (proposedFingerprint === currentFingerprint) {
    return { outcome: "invalid", reason: "rotation_key_must_be_new" };
  }
  if (approval.status !== "approved") {
    return { outcome: "rotation_not_approved", reason: "explicit_local_approval_required" };
  }
  if (typeof approval.approval_id !== "string" || !approval.approval_id ||
      approval.participant_id !== participantId ||
      approval.origin !== origin || approval.jwks_uri !== normalizedJwksUri ||
      approval.previous_fingerprint !== currentFingerprint ||
      approval.next_fingerprint !== proposedFingerprint ||
      !Number.isFinite(Date.parse(approval.approved_at)) ||
      !Number.isFinite(Date.parse(approval.effective_at))) {
    return { outcome: "invalid", reason: "rotation_approval_binding_invalid" };
  }
  const approvedAt = Date.parse(approval.approved_at);
  const effectiveAt = Date.parse(approval.effective_at);
  if (effectiveAt < approvedAt) {
    return { outcome: "invalid", reason: "rotation_effective_before_approval" };
  }
  if (now < effectiveAt) {
    return { outcome: "rotation_pending", reason: "rotation_not_yet_effective" };
  }
  if (approval.expires_at !== undefined) {
    const expiresAt = Date.parse(approval.expires_at);
    if (!Number.isFinite(expiresAt) || expiresAt <= now || expiresAt <= effectiveAt) {
      return { outcome: "rotation_expired", reason: "rotation_approval_expired_or_invalid" };
    }
  }
  return {
    outcome: "rotation_approved",
    reason: "explicit_local_rotation_approval_matches_both_keys",
    approvalId: approval.approval_id,
    previousFingerprint: currentFingerprint,
    nextFingerprint: proposedFingerprint,
    effectiveAt: new Date(effectiveAt).toISOString(),
    requiresLocalAnchorUpdate: true
  };
}
