import { readFileSync } from "node:fs";
import test from "node:test";
import assert from "node:assert/strict";
import { evaluateKeyPolicy } from "./evaluate.mjs";

const now = "2026-12-26T12:00:00Z";
const fetchedAt = "2026-12-26T11:58:00Z";
const active = {
  kid: "key-active",
  fep_status: "active",
  fep_not_before: "2026-12-01T00:00:00Z",
  fep_not_after: "2027-01-01T00:00:00Z"
};
const retired = { ...active, kid: "key-retired", fep_status: "retired" };
const revoked = { ...active, kid: "key-revoked", fep_status: "revoked", fep_revoked_at: "2026-12-26T11:59:00Z" };
const jwks = { keys: [active, retired, revoked] };
const evaluate = (overrides = {}) => evaluateKeyPolicy({
  jwks, kid: "key-active", now, fetchedAt, ...overrides
});

test("active key can verify and sign within its validity interval", () => {
  assert.equal(evaluate().outcome, "valid");
  assert.equal(evaluate({ operation: "sign" }).outcome, "valid");
});

test("retired key can verify but cannot sign", () => {
  assert.equal(evaluate({ kid: "key-retired" }).outcome, "valid");
  assert.equal(evaluate({ kid: "key-retired", operation: "sign" }).reason, "retired_key_cannot_sign");
});

test("revoked key is rejected even when its revocation follows the proof's claimed creation time", () => {
  assert.equal(evaluate({ kid: "key-revoked" }).outcome, "revoked_key");
});

test("unknown key is distinguished from unavailable stale key set", () => {
  assert.equal(evaluate({ kid: "not-published" }).outcome, "unknown_key");
  assert.equal(evaluate({ fetchedAt: "2026-12-26T11:54:59Z", kid: "not-published" }).outcome, "unavailable");
});

test("not-before is inclusive and not-after is exclusive", () => {
  const atStart = evaluate({ now: active.fep_not_before, fetchedAt: active.fep_not_before });
  const atEnd = evaluate({ now: active.fep_not_after, fetchedAt: "2026-12-31T23:59:00Z" });
  assert.equal(atStart.outcome, "valid");
  assert.equal(atEnd.outcome, "expired_key");
});

test("unknown states, duplicate kids and malformed intervals fail closed", () => {
  assert.equal(evaluate({ jwks: { keys: [{ ...active, fep_status: "suspended" }] } }).outcome, "unsupported");
  assert.equal(evaluate({ jwks: { keys: [active, { ...active }] } }).reason, "duplicate_kid");
  assert.equal(evaluate({ jwks: { keys: [{ ...active, fep_not_before: active.fep_not_after }] } }).outcome, "invalid");
});

test("invalid operation and future fetch timestamp are rejected", () => {
  assert.equal(evaluate({ operation: "delete" }).outcome, "unsupported");
  assert.equal(evaluate({ fetchedAt: "2026-12-26T12:01:00Z" }).outcome, "invalid");
});


test("shared key lifecycle corpus 1.0 matches policy outcomes and reasons", () => {
  const corpus = JSON.parse(readFileSync("../../tests/fixtures/fep-v0.2-key-lifecycle-cases-1.0.json", "utf8"));
  assert.equal(corpus.corpus_version, "1.0");
  const baseKey = {
    kid: "shared-test-key",
    kty: "OKP",
    crv: "Ed25519",
    use: "sig",
    alg: "EdDSA",
    fep_status: "active",
    fep_not_before: "2026-12-01T00:00:00Z",
    fep_not_after: "2027-01-01T00:00:00Z"
  };
  for (const item of corpus.cases) {
    const key = item.key_state === "unknown" ? null :
      item.key_state === "retired" ? { ...baseKey, fep_status: "retired" } :
      item.key_state === "revoked" ? { ...baseKey, fep_status: "revoked", fep_revoked_at: "2026-12-26T11:59:00Z" } :
      item.key_state === "invalid_interval" ? { ...baseKey, fep_not_before: baseKey.fep_not_after } :
      baseKey;
    const keys = item.key_state === "duplicate" ? [baseKey, { ...baseKey }] : key ? [key] : [];
    const result = evaluateKeyPolicy({
      jwks: { keys },
      kid: "shared-test-key",
      operation: item.operation,
      now: item.now ?? corpus.defaults.now,
      fetchedAt: item.fetched_at ?? corpus.defaults.fetched_at,
      maxAgeSeconds: corpus.defaults.max_age_seconds
    });
    assert.equal(result.outcome, item.expected_outcome, item.id + " outcome");
    assert.equal(result.reason, item.expected_reason, item.id + " reason");
  }
});
