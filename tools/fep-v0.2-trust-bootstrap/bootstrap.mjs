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
