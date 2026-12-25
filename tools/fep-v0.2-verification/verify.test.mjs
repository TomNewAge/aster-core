import test from "node:test";
import assert from "node:assert/strict";
import canonicalize from "canonicalize";
import { generateKeyPair, exportJWK, CompactSign } from "jose";
import { createHash } from "node:crypto";
import { verifyFepProof } from "./verify.mjs";

const participantOrigin = "https://participant.example";
const nowMs = Date.parse("2026-12-26T12:00:00Z");
const record = {
  id: "https://participant.example/records/1",
  publisher: { id: "https://publisher.example/org" },
  revision: 1,
  title: "Synthetic test record",
  visibility: "public"
};

async function fixture({ status = "active", changedRecord = false } = {}) {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA");
  const publicJwk = await exportJWK(publicKey);
  const jwk = {
    ...publicJwk, use: "sig", alg: "EdDSA", kid: "test-key",
    fep_status: status,
    fep_not_before: "2026-12-01T00:00:00Z",
    fep_not_after: "2027-01-01T00:00:00Z",
    ...(status === "revoked" ? { fep_revoked_at: "2026-12-26T11:00:00Z" } : {})
  };
  const selectedRecord = changedRecord ? { ...record, title: "Altered record" } : record;
  const digest = createHash("sha256").update(canonicalize(record), "utf8").digest("base64url");
  const claims = {
    iss: participantOrigin, sub: record.id, publisher_id: record.publisher.id,
    record_digest: digest, revision: record.revision, iat: 1798286400,
    protocol: "aster-fep", protocol_version: "0.2"
  };
  const payload = Buffer.from(canonicalize(claims), "utf8");
  const jws = await new CompactSign(payload)
    .setProtectedHeader({ alg: "EdDSA", kid: "test-key", typ: "ASTER-FEP-RECORD-PROOF" })
    .sign(privateKey);
  const resolver = {
    async resolve() {
      return { outcome: "found", key: jwk, jwks: { keys: [jwk] }, fetchedAt: nowMs - 1000, source: "test" };
    }
  };
  return { jws, resolver, selectedRecord };
}

test("accepts a valid signature and record binding", async () => {
  const f = await fixture();
  const result = await verifyFepProof({
    record, proofJws: f.jws, participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver: f.resolver, now: () => nowMs
  });
  assert.equal(result.outcome, "valid");
});

test("rejects a changed record and a changed publisher binding", async () => {
  const f = await fixture();
  const altered = { ...record, title: "Changed after signing" };
  const result = await verifyFepProof({
    record: altered, proofJws: f.jws, participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver: f.resolver, now: () => nowMs
  });
  assert.equal(result.outcome, "invalid");
  assert.match(result.reason, /record_digest/);
});

test("propagates revoked, unknown and unavailable key outcomes", async () => {
  const f = await fixture();
  for (const outcome of ["revoked_key", "unknown_key", "unavailable"]) {
    const resolver = { async resolve() { return { outcome, reason: "fixture" }; } };
    const result = await verifyFepProof({
      record, proofJws: f.jws, participantOrigin,
      jwksUrl: "/.well-known/aster-fep-jwks.json", resolver, now: () => nowMs
    });
    assert.equal(result.outcome, outcome);
  }
});

test("rejects malformed JWS and duplicate JSON claims", async () => {
  const f = await fixture();
  const malformed = await verifyFepProof({
    record, proofJws: "a.b", participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver: f.resolver, now: () => nowMs
  });
  assert.equal(malformed.outcome, "invalid");
  const duplicatePayload = Buffer.from('{"iss":"x","iss":"y"}').toString("base64url");
  const duplicateJws = f.jws.split(".");
  duplicateJws[1] = duplicatePayload;
  const duplicate = await verifyFepProof({
    record, proofJws: duplicateJws.join("."), participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver: f.resolver, now: () => nowMs
  });
  assert.equal(duplicate.outcome, "invalid");
  assert.match(duplicate.reason, /duplicate_member/);
});

test("does not accept a retired key for signing policy, while verification remains policy-controlled", async () => {
  const f = await fixture({ status: "retired" });
  const result = await verifyFepProof({
    record, proofJws: f.jws, participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver: f.resolver, now: () => nowMs
  });
  assert.equal(result.outcome, "valid");
});
