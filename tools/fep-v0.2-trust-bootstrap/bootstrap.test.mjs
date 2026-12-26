import test from "node:test";
import assert from "node:assert/strict";
import { ed25519JwkFingerprint, evaluateParticipantTrust } from "./bootstrap.mjs";

const jwk = {
  kty: "OKP",
  crv: "Ed25519",
  x: "11qYAYdk9Jx8X3kQvV9xK9eQq3X5y9vGm7JQ8fK8k2A",
  kid: "node-b-2026"
};
const origin = "https://node-b.example";
const jwksUri = "https://node-b.example/.well-known/jwks.json";
const fingerprint = ed25519JwkFingerprint(jwk);
const anchor = {
  participant_id: "participant-b",
  origin,
  jwks_uri: jwksUri,
  key_fingerprint: fingerprint,
  fingerprint_algorithm: "sha-256",
  status: "active"
};
const evaluate = (overrides = {}) => evaluateParticipantTrust({
  trustAnchors: [anchor],
  participantId: "participant-b",
  participantOrigin: origin,
  jwksUri,
  jwk,
  ...overrides
});

test("RFC 7638 Ed25519 public JWK fingerprint is deterministic", () => {
  assert.equal(ed25519JwkFingerprint(jwk), fingerprint);
  assert.equal(fingerprint.length, 43);
});

test("matching local trust anchor and key are accepted", () => {
  assert.equal(evaluate().outcome, "trusted");
});

test("unknown participant and duplicate anchors fail closed", () => {
  assert.equal(evaluate({ trustAnchors: [] }).outcome, "unknown_participant");
  assert.equal(evaluate({ trustAnchors: [anchor, anchor] }).reason, "duplicate_participant_trust_anchor");
});

test("participant origin and JWKS URI must match the local anchor", () => {
  assert.equal(evaluate({ participantOrigin: "https://imposter.example", jwksUri: "https://imposter.example/.well-known/jwks.json" }).reason, "participant_origin_mismatch");
  assert.equal(evaluate({ jwksUri: "https://imposter.example/jwks.json" }).reason, "jwks_uri_must_be_canonical_same_origin_https");
  assert.equal(evaluate({ jwksUri: `${jwksUri}?token=ambiguous` }).reason, "jwks_uri_must_be_canonical_same_origin_https");
});

test("unexpected key substitution is rejected", () => {
  const otherKey = { ...jwk, x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
  assert.equal(evaluate({ jwk: otherKey }).outcome, "key_mismatch");
});

test("suspended and unknown anchor states fail closed", () => {
  assert.equal(evaluate({ trustAnchors: [{ ...anchor, status: "suspended" }] }).outcome, "suspended");
  assert.equal(evaluate({ trustAnchors: [{ ...anchor, status: "pending" }] }).outcome, "unsupported");
});

test("private, wrong-curve and malformed public keys are rejected", () => {
  assert.equal(evaluate({ jwk: { ...jwk, d: "private" } }).outcome, "invalid");
  assert.equal(evaluate({ jwk: { ...jwk, crv: "X25519" } }).outcome, "invalid");
  assert.equal(evaluate({ jwk: { ...jwk, x: "not-a-key" } }).outcome, "invalid");
});

test("non-HTTPS and noncanonical origins are rejected", () => {
  assert.equal(evaluate({ participantOrigin: "http://node-b.example" }).outcome, "invalid");
  assert.equal(evaluate({ participantOrigin: "https://node-b.example/path" }).outcome, "invalid");
});
