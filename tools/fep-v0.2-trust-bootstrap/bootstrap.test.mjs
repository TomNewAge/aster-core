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

import { createKeyResolver } from "../fep-v0.2-key-resolver/resolver.mjs";
import { createPinnedHttpsFetch } from "../fep-v0.2-network-policy/network-policy.mjs";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";

test("JWKS retrieval, pinned transport and local participant trust compose into one fail-closed flow", async () => {
  const publishedJwk = {
    ...jwk,
    use: "sig",
    alg: "EdDSA",
    fep_status: "active",
    fep_not_before: "2026-12-01T00:00:00Z",
    fep_not_after: "2027-01-01T00:00:00Z"
  };
  const publishedBody = JSON.stringify({ keys: [publishedJwk] });
  let dnsCalls = 0;
  let requestOptions;
  const fetchImpl = createPinnedHttpsFetch({
    resolveDns: async hostname => {
      dnsCalls++;
      assert.equal(hostname, "node-b.example");
      return ["1.1.1.1"];
    },
    requestImpl: (_url, options, callback) => {
      requestOptions = options;
      const req = new EventEmitter();
      req.end = () => {
        const res = new PassThrough();
        res.statusCode = 200;
        res.headers = {
          "content-type": "application/jwk-set+json",
          "cache-control": "max-age=60"
        };
        callback(res);
        res.end(publishedBody);
      };
      req.destroy = error => req.emit("error", error);
      return req;
    }
  });
  const resolver = createKeyResolver({ fetchImpl });
  const resolved = await resolver.resolve({
    participantOrigin: origin,
    jwksUrl: jwksUri,
    kid: publishedJwk.kid
  });
  assert.equal(resolved.outcome, "found");
  const trusted = evaluateParticipantTrust({
    trustAnchors: [{ ...anchor, key_fingerprint: ed25519JwkFingerprint(jwk) }],
    participantId: "participant-b",
    participantOrigin: origin,
    jwksUri,
    jwk: resolved.key
  });
  assert.equal(trusted.outcome, "trusted");
  assert.equal(dnsCalls, 1);
  assert.equal(requestOptions.servername, "node-b.example");
  assert.equal(requestOptions.rejectUnauthorized, true);

  const substituted = { ...resolved.key, x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
  const rejected = evaluateParticipantTrust({
    trustAnchors: [anchor],
    participantId: "participant-b",
    participantOrigin: origin,
    jwksUri,
    jwk: substituted
  });
  assert.equal(rejected.outcome, "key_mismatch");
});


import { evaluateApprovedKeyRotation } from "./bootstrap.mjs";

const proposedJwk = {
  ...jwk,
  x: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
};
const rotationApproval = {
  approval_id: "rotation-2026-001",
  status: "approved",
  participant_id: "participant-b",
  origin,
  jwks_uri: jwksUri,
  previous_fingerprint: fingerprint,
  next_fingerprint: ed25519JwkFingerprint(proposedJwk),
  approved_at: "2026-12-26T09:00:00Z",
  effective_at: "2026-12-26T10:00:00Z",
  expires_at: "2026-12-27T10:00:00Z"
};
const rotationArgs = {
  anchor,
  participantId: "participant-b",
  participantOrigin: origin,
  jwksUri,
  currentJwk: jwk,
  proposedJwk,
  approval: rotationApproval,
  now: Date.parse("2026-12-26T12:00:00Z")
};

test("accepts a proposed key only with a matching explicit local rotation approval", () => {
  const result = evaluateApprovedKeyRotation(rotationArgs);
  assert.equal(result.outcome, "rotation_approved");
  assert.equal(result.requiresLocalAnchorUpdate, true);
  assert.equal(result.previousFingerprint, fingerprint);
  assert.equal(result.nextFingerprint, rotationApproval.next_fingerprint);
});

test("rejects unapproved, pending, expired and mismatched rotation approvals", () => {
  assert.equal(evaluateApprovedKeyRotation({
    ...rotationArgs, approval: { ...rotationApproval, status: "pending" }
  }).outcome, "rotation_not_approved");
  assert.equal(evaluateApprovedKeyRotation({
    ...rotationArgs, now: Date.parse("2026-12-26T09:30:00Z")
  }).outcome, "rotation_pending");
  assert.equal(evaluateApprovedKeyRotation({
    ...rotationArgs, now: Date.parse("2026-12-28T00:00:00Z")
  }).outcome, "rotation_expired");
  assert.equal(evaluateApprovedKeyRotation({
    ...rotationArgs, approval: { ...rotationApproval, next_fingerprint: fingerprint }
  }).reason, "rotation_approval_binding_invalid");
  assert.equal(evaluateApprovedKeyRotation({
    ...rotationArgs, approval: { ...rotationApproval, effective_at: "2026-12-25T08:00:00Z" }
  }).reason, "rotation_effective_before_approval");
});

test("rejects a rotation if the current key no longer matches the local trust anchor", () => {
  const result = evaluateApprovedKeyRotation({
    ...rotationArgs,
    currentJwk: proposedJwk
  });
  assert.equal(result.outcome, "key_mismatch");
  assert.equal(result.reason, "current_key_does_not_match_anchor");
});

test("does not allow rotation while the participant trust anchor is suspended", () => {
  const result = evaluateApprovedKeyRotation({
    ...rotationArgs,
    anchor: { ...anchor, status: "suspended" }
  });
  assert.equal(result.outcome, "suspended");
});
