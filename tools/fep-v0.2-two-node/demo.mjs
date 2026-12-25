import assert from "node:assert/strict";
import { generateKeyPairSync, createHash } from "node:crypto";
import canonicalize from "canonicalize";
import { SignJWT } from "jose";
import { ed25519JwkFingerprint, evaluateParticipantTrust } from "../fep-v0.2-trust-bootstrap/bootstrap.mjs";

const originA = "https://node-a.example";
const originB = "https://node-b.example";
const jwksA = originA + "/.well-known/jwks.json";
const jwksB = originB + "/.well-known/jwks.json";

function createParticipant(id, origin) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicJwk = publicKey.export({ format: "jwk" });
  const kid = id + "-key-1";
  const jwk = { ...publicJwk, kid, use: "sig", alg: "EdDSA", fep_status: "active",
    fep_not_before: "2026-01-01T00:00:00Z", fep_not_after: "2028-01-01T00:00:00Z" };
  const fingerprint = ed25519JwkFingerprint(jwk);
  return { id, origin, jwksUri: origin + "/.well-known/jwks.json", privateKey, jwk, fingerprint };
}

async function publishProof(participant, record) {
  const digest = createHash("sha256")
    .update(Buffer.from(canonicalize(record), "utf8"))
    .digest("base64url");
  const claims = {
    iss: participant.origin,
    sub: record.id,
    publisher_id: record.publisher.id,
    record_digest: digest,
    revision: record.revision,
    protocol: "aster-fep",
    protocol_version: "0.2",
    iat: Math.floor(Date.now() / 1000)
  };
  return new SignJWT(claims)
    .setProtectedHeader({ alg: "EdDSA", typ: "ASTER-FEP-RECORD-PROOF", kid: participant.jwk.kid })
    .sign(participant.privateKey);
}

function trust(sender) {
  const anchor = {
    participant_id: sender.id,
    origin: sender.origin,
    jwks_uri: sender.jwksUri,
    key_fingerprint: sender.fingerprint,
    fingerprint_algorithm: "sha-256",
    status: "active"
  };
  return evaluateParticipantTrust({
    trustAnchors: [anchor],
    participantId: sender.id,
    participantOrigin: sender.origin,
    jwksUri: sender.jwksUri,
    jwk: sender.jwk
  });
}

const A = createParticipant("participant-a", originA);
const B = createParticipant("participant-b", originB);

const recordA = { id: "record-a-001", publisher: { id: A.id }, revision: 1, title: "Synthetic public record from A" };
const recordB = { id: "record-b-001", publisher: { id: B.id }, revision: 1, title: "Synthetic public record from B" };

const proofA = await publishProof(A, recordA);
const proofB = await publishProof(B, recordB);

// A and B independently approve only the other participant's public key.
assert.equal(trust(B).outcome, "trusted");
assert.equal(trust(A).outcome, "trusted");

// Demonstrate one-way trust: A's local store contains B, while B has no anchor for A.
const oneWay = evaluateParticipantTrust({
  trustAnchors: [{
    participant_id: B.id, origin: B.origin, jwks_uri: B.jwksUri,
    key_fingerprint: B.fingerprint, fingerprint_algorithm: "sha-256", status: "active"
  }],
  participantId: A.id,
  participantOrigin: A.origin,
  jwksUri: A.jwksUri,
  jwk: A.jwk
});
assert.equal(oneWay.outcome, "unknown_participant");

// Verify each proof with the existing FEP verification engine using isolated in-memory JWKS fetches.
const { verifyFepProof } = await import("../fep-v0.2-verification/verify.mjs");
const { createKeyResolver } = await import("../fep-v0.2-key-resolver/resolver.mjs");

function resolverFor(participant, localTrustAnchors) {
  const document = { keys: [participant.jwk] };
  const baseResolver = createKeyResolver({
    now: () => Date.now(),
    fetchImpl: async (url, options) => ({
      ok: true,
      status: 200,
      headers: {
        get(name) {
          if (name === "content-type") return "application/jwk-set+json";
          if (name === "cache-control") return "max-age=300";
          if (name === "etag") return '"demo-v1"';
          return null;
        }
      },
      async text() { return JSON.stringify(document); }
    })
  });
  return { async resolve(input) {
    const resolved = await baseResolver.resolve(input);
    if (resolved.outcome !== "found") return resolved;
    const decision = evaluateParticipantTrust({ trustAnchors: localTrustAnchors, participantId: participant.id, participantOrigin: input.participantOrigin, jwksUri: input.jwksUrl, jwk: resolved.key });
    return decision.outcome === "trusted" ? resolved : { outcome: decision.outcome, reason: decision.reason };
  }};
}

const anchorFor = (p) => ({ participant_id: p.id, origin: p.origin, jwks_uri: p.jwksUri, key_fingerprint: p.fingerprint, fingerprint_algorithm: "sha-256", status: "active" });

const verifyBAtA = await verifyFepProof({
  record: recordB, proofJws: proofB, participantOrigin: B.origin,
  jwksUrl: B.jwksUri, resolver: resolverFor(B, [anchorFor(B)])
});
const verifyAAtB = await verifyFepProof({
  record: recordA, proofJws: proofA, participantOrigin: A.origin,
  jwksUrl: A.jwksUri, resolver: resolverFor(A, [anchorFor(A)])
});

assert.equal(verifyBAtA.outcome, "valid");
assert.equal(verifyAAtB.outcome, "valid");

const tampered = { ...recordB, title: "Modified after signing" };
const tamperedResult = await verifyFepProof({ record: tampered, proofJws: proofB, participantOrigin: B.origin, jwksUrl: B.jwksUri, resolver: resolverFor(B, [anchorFor(B)]) });
assert.equal(tamperedResult.outcome, "invalid");
assert.equal(tamperedResult.reason, "claim_binding_mismatch:record_digest");

const unknownTrustResult = await verifyFepProof({ record: recordB, proofJws: proofB, participantOrigin: B.origin, jwksUrl: B.jwksUri, resolver: resolverFor(B, []) });
assert.equal(unknownTrustResult.outcome, "unknown_participant");

console.log(JSON.stringify({
  demo: "FEP 0.2 isolated two-node federation",
  participants: [A.id, B.id],
  mutualTrust: "trusted",
  oneWayTrustCheck: oneWay.outcome,
  tampering: tamperedResult.outcome,
  missingLocalAnchor: unknownTrustResult.outcome,
  crossVerification: { A_verifies_B: verifyBAtA.outcome, B_verifies_A: verifyAAtB.outcome },
  data: "synthetic only",
  network: "in-memory mock JWKS; no live network"
}, null, 2));
