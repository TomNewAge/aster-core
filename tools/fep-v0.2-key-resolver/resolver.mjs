/**
 * Minimal FEP 0.2 JWKS resolver with bounded in-memory caching.
 *
 * Security boundary: only HTTPS JWKS URLs on the participant's exact origin
 * are accepted. Redirects are disabled. This does not replace deployment-level
 * egress controls, DNS/IP-range protections, TLS validation, or a full schema
 * validator. It is an isolated reference component, not production-ready.
 */

const MAX_CACHE_SECONDS = 300;
const DEFAULT_MAX_RESPONSE_BYTES = 256 * 1024;

function parseCacheMaxAge(header) {
  if (typeof header !== "string") return null;
  const match = header.match(/(?:^|,)\s*max-age\s*=\s*"?([0-9]+)"?\s*(?:,|$)/i);
  if (!match) return null;
  const seconds = Number(match[1]);
  return Number.isSafeInteger(seconds) && seconds >= 0 && seconds <= MAX_CACHE_SECONDS
    ? seconds
    : null;
}

function validateUrl(participantOrigin, jwksUrl) {
  let origin;
  let target;
  try {
    origin = new URL(participantOrigin);
    target = new URL(jwksUrl, origin);
  } catch {
    throw new Error("invalid_participant_or_jwks_url");
  }
  if (origin.protocol !== "https:" || target.protocol !== "https:") {
    throw new Error("https_required");
  }
  if (origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash) {
    throw new Error("participant_origin_must_be_origin_only");
  }
  if (target.origin !== origin.origin || target.username || target.password || target.hash) {
    throw new Error("jwks_url_must_be_same_origin");
  }
  return { origin: origin.origin, target: target.href };
}

function validateJwksDocument(document) {
  if (!document || typeof document !== "object" || !Array.isArray(document.keys)) {
    throw new Error("invalid_jwks_document");
  }
  const seen = new Set();
  for (const key of document.keys) {
    if (!key || typeof key !== "object" || Array.isArray(key)) throw new Error("invalid_jwk");
    if (typeof key.kid !== "string" || !/^[A-Za-z0-9._~-]{1,128}$/.test(key.kid)) {
      throw new Error("invalid_kid");
    }
    if (seen.has(key.kid)) throw new Error("duplicate_kid");
    seen.add(key.kid);
    if (key.kty !== "OKP" || key.crv !== "Ed25519" || key.use !== "sig" || key.alg !== "EdDSA") {
      throw new Error("unsupported_key_profile");
    }
    if (typeof key.x !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(key.x)) {
      throw new Error("invalid_public_key_material");
    }
    if (Object.hasOwn(key, "d")) throw new Error("private_key_material_in_public_jwks");
    if (!["active", "retired", "revoked"].includes(key.fep_status)) {
      throw new Error("unknown_key_state");
    }
    const before = Date.parse(key.fep_not_before);
    const after = Date.parse(key.fep_not_after);
    if (!Number.isFinite(before) || !Number.isFinite(after) || before >= after) {
      throw new Error("invalid_key_validity_interval");
    }
    if (key.fep_status === "revoked") {
      if (!Number.isFinite(Date.parse(key.fep_revoked_at))) throw new Error("missing_or_invalid_revocation_time");
    } else if (Object.hasOwn(key, "fep_revoked_at")) {
      throw new Error("unexpected_revocation_time");
    }
  }
  return document;
}

async function readBoundedJson(response, maxBytes) {
  const declared = Number(response.headers?.get?.("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) throw new Error("jwks_response_too_large");
  let text;
  if (response.body?.getReader) {
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    const parts = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel();
          throw new Error("jwks_response_too_large");
        }
        parts.push(decoder.decode(value, { stream: true }));
      }
      parts.push(decoder.decode());
      text = parts.join("");
    } catch (error) {
      if (error?.message === "jwks_response_too_large") throw error;
      throw new Error("invalid_jwks_json");
    } finally {
      reader.releaseLock();
    }
  } else {
    text = await response.text();
    if (Buffer.byteLength(text, "utf8") > maxBytes) throw new Error("jwks_response_too_large");
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new Error("invalid_jwks_json");
  }
}

export function createKeyResolver({
  fetchImpl = globalThis.fetch,
  now = () => Date.now(),
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  timeoutMs = 5000
} = {}) {
  if (typeof fetchImpl !== "function") throw new Error("fetch_unavailable");
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) {
    throw new Error("invalid_max_response_bytes");
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 60000) {
    throw new Error("invalid_timeout_ms");
  }
  const cache = new Map();

  async function resolve({ participantOrigin, jwksUrl, kid }) {
    if (typeof kid !== "string" || !kid) return { outcome: "invalid", reason: "invalid_kid" };
    let urls;
    try {
      urls = validateUrl(participantOrigin, jwksUrl);
    } catch (error) {
      return { outcome: "invalid", reason: error.message };
    }

    const cached = cache.get(urls.target);
    const currentTime = now();
    if (!Number.isFinite(currentTime)) return { outcome: "invalid", reason: "invalid_clock" };
    if (cached && currentTime < cached.expiresAt) {
      const key = cached.document.keys.find((entry) => entry.kid === kid);
      return key
        ? { outcome: "found", key, jwks: cached.document, fetchedAt: cached.fetchedAt, source: "fresh_cache" }
        : { outcome: "unknown_key", reason: "kid_not_published", jwks: cached.document, fetchedAt: cached.fetchedAt, source: "fresh_cache" };
    }

    const headers = { accept: "application/jwk-set+json, application/json" };
    if (cached?.etag) headers["if-none-match"] = cached.etag;

    let response;
    let document;
    let maxAge;
    let etag;
    const controller = new AbortController();
    let timeoutHandle;
    let timedOut = false;
    let timeoutPromise;
    try {
      timeoutPromise = new Promise((_, reject) => {
        timeoutHandle = setTimeout(() => {
          timedOut = true;
          controller.abort();
          reject(new Error("jwks_request_timeout"));
        }, timeoutMs);
      });
      response = await Promise.race([
        fetchImpl(urls.target, { method: "GET", headers, redirect: "error", signal: controller.signal }),
        timeoutPromise
      ]);

      etag = response.headers?.get?.("etag") ?? cached?.etag ?? null;
      if (response.status === 304 && cached) {
        document = cached.document;
        maxAge = parseCacheMaxAge(response.headers?.get?.("cache-control")) ?? cached.maxAge;
      } else {
        if (!response.ok) return { outcome: "unavailable", reason: "jwks_http_error" };
        const contentType = response.headers?.get?.("content-type") ?? "";
        if (!/^application\\/(?:jwk-set\\+json|json)(?:\\s*;|$)/i.test(contentType)) {
          return { outcome: "invalid", reason: "unexpected_content_type" };
        }
        maxAge = parseCacheMaxAge(response.headers?.get?.("cache-control"));
        if (maxAge === null) return { outcome: "invalid", reason: "missing_or_excessive_cache_max_age" };
        document = validateJwksDocument(await Promise.race([readBoundedJson(response, maxResponseBytes), timeoutPromise]));
      }
    } catch (error) {
      if (timedOut || error?.message === "jwks_request_timeout") {
        return { outcome: "unavailable", reason: "jwks_request_timeout" };
      }
      if (error?.message === "invalid_jwks_json" || error?.message === "jwks_response_too_large" ||
          error?.message === "invalid_jwks_document" || error?.message === "invalid_jwk" ||
          error?.message === "invalid_kid" || error?.message === "duplicate_kid" ||
          error?.message === "unsupported_key_profile" || error?.message === "invalid_public_key_material" ||
          error?.message === "private_key_material_in_public_jwks" || error?.message === "unknown_key_state" ||
          error?.message === "invalid_key_validity_interval" || error?.message === "missing_or_invalid_revocation_time" ||
          error?.message === "unexpected_revocation_time") {
        return { outcome: "invalid", reason: error.message };
      }
      return { outcome: "unavailable", reason: "jwks_fetch_failed" };
    } finally {
      clearTimeout(timeoutHandle);
    }

    const fetchedAt = now();
    if (!Number.isFinite(fetchedAt) || fetchedAt < currentTime) {
      return { outcome: "invalid", reason: "invalid_clock" };
    }
    const entry = {
      document,
      etag,
      maxAge,
      fetchedAt,
      expiresAt: fetchedAt + maxAge * 1000
    };
    cache.set(urls.target, entry);
    const key = document.keys.find((item) => item.kid === kid);
    return key
      ? { outcome: "found", key, jwks: document, fetchedAt, source: response.status === 304 ? "revalidated_cache" : "network" }
      : { outcome: "unknown_key", reason: "kid_not_published", jwks: document, fetchedAt, source: response.status === 304 ? "revalidated_cache" : "network" };
  }

  return { resolve, clear: () => cache.clear() };
}
