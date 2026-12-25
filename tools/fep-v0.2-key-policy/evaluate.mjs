/**
 * FEP 0.2 key lifecycle policy evaluator.
 *
 * Pure policy function: no network access, cache implementation, clock access,
 * key import, or signature verification. Callers must supply the key-set fetch
 * time and evaluation time. This module is an isolated reference component,
 * not a production resolver.
 */
const parseTime = (value) => {
  const ms = typeof value === "string" ? Date.parse(value) : NaN;
  return Number.isFinite(ms) ? ms : null;
};

export function evaluateKeyPolicy({
  jwks,
  kid,
  operation = "verify",
  now,
  fetchedAt,
  maxAgeSeconds = 300
}) {
  if (operation !== "verify" && operation !== "sign") {
    return { outcome: "unsupported", reason: "unsupported_operation" };
  }
  if (!Number.isInteger(maxAgeSeconds) || maxAgeSeconds < 0) {
    return { outcome: "invalid", reason: "invalid_max_age" };
  }

  const nowMs = parseTime(now);
  const fetchedAtMs = parseTime(fetchedAt);
  if (nowMs === null || fetchedAtMs === null || fetchedAtMs > nowMs) {
    return { outcome: "invalid", reason: "invalid_evaluation_time" };
  }

  // A stale set cannot establish either presence or absence of a key.
  if (nowMs - fetchedAtMs > maxAgeSeconds * 1000) {
    return { outcome: "unavailable", reason: "key_set_stale" };
  }

  if (!jwks || !Array.isArray(jwks.keys) || typeof kid !== "string" || !kid) {
    return { outcome: "invalid", reason: "invalid_key_set_or_kid" };
  }

  const matches = jwks.keys.filter((key) => key?.kid === kid);
  if (matches.length > 1) {
    return { outcome: "invalid", reason: "duplicate_kid" };
  }
  if (matches.length === 0) {
    return { outcome: "unknown_key", reason: "kid_not_published" };
  }

  const key = matches[0];
  if (key.fep_status === "revoked") {
    return { outcome: "revoked_key", reason: "key_revoked" };
  }
  if (key.fep_status !== "active" && key.fep_status !== "retired") {
    return { outcome: "unsupported", reason: "unknown_key_state" };
  }

  const notBefore = parseTime(key.fep_not_before);
  const notAfter = parseTime(key.fep_not_after);
  if (notBefore === null || notAfter === null || notBefore >= notAfter) {
    return { outcome: "invalid", reason: "invalid_key_validity_interval" };
  }
  if (nowMs < notBefore || nowMs >= notAfter) {
    return { outcome: "expired_key", reason: "outside_key_validity_interval" };
  }

  if (operation === "sign" && key.fep_status !== "active") {
    return { outcome: "invalid", reason: "retired_key_cannot_sign" };
  }

  return {
    outcome: "valid",
    reason: key.fep_status === "retired" ? "retired_key_historical_verification" : "active_key",
    key
  };
}
