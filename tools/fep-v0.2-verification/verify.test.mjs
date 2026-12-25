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
  return { jws, resolver, selectedRecord, privateKey, jwk, claims };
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

test("rejects a resolved JWK whose kid differs from the protected header", async () => {
  const f = await fixture();
  const resolver = {
    async resolve() {
      const wrong = { ...f.jwk, kid: "different-key" };
      return { outcome: "found", key: wrong, jwks: { keys: [wrong] }, fetchedAt: nowMs - 1000 };
    }
  };
  const result = await verifyFepProof({
    record, proofJws: f.jws, participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver, now: () => nowMs
  });
  assert.equal(result.outcome, "invalid");
  assert.equal(result.reason, "resolved_key_kid_mismatch");
});

test("rejects a resolver key that differs from the key selected by lifecycle policy", async () => {
  const f = await fixture();
  const other = { ...f.jwk, x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" };
  const resolver = {
    async resolve() {
      return { outcome: "found", key: other, jwks: { keys: [f.jwk] }, fetchedAt: nowMs - 1000 };
    }
  };
  const result = await verifyFepProof({
    record, proofJws: f.jws, participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver, now: () => nowMs
  });
  assert.equal(result.outcome, "invalid");
  assert.equal(result.reason, "resolved_key_policy_mismatch");
});

test("rejects a proof with a valid signature but a false issuer claim", async () => {
  const f = await fixture();
  const claims = { ...f.claims, iss: "https://attacker.example" };
  const forged = await new CompactSign(Buffer.from(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", kid: "test-key", typ: "ASTER-FEP-RECORD-PROOF" })
    .sign(f.privateKey);
  const result = await verifyFepProof({
    record, proofJws: forged, participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver: f.resolver, now: () => nowMs
  });
  assert.equal(result.outcome, "invalid");
  assert.equal(result.reason, "claim_binding_mismatch:iss");
});

test("rejects a proof with a valid signature but a false publisher claim", async () => {
  const f = await fixture();
  const claims = { ...f.claims, publisher_id: "https://attacker.example/org" };
  const forged = await new CompactSign(Buffer.from(canonicalize(claims)))
    .setProtectedHeader({ alg: "EdDSA", kid: "test-key", typ: "ASTER-FEP-RECORD-PROOF" })
    .sign(f.privateKey);
  const result = await verifyFepProof({
    record, proofJws: forged, participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver: f.resolver, now: () => nowMs
  });
  assert.equal(result.outcome, "invalid");
  assert.equal(result.reason, "claim_binding_mismatch:publisher_id");
});

test("rejects a cryptographically altered signature", async () => {
  const f = await fixture();
  const parts = f.jws.split(".");
  const signature = Buffer.from(parts[2], "base64url");
  signature[0] ^= 1;
  parts[2] = signature.toString("base64url");
  const result = await verifyFepProof({
    record, proofJws: parts.join("."), participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json", resolver: f.resolver, now: () => nowMs
  });
  assert.equal(result.outcome, "invalid");
  assert.equal(result.reason, "jws_signature_verification_failed");
});

test("integrates resolver revalidation with retired-key verification, revocation and outage handling", async () => {
  const { createKeyResolver } = await import("../fep-v0.2-key-resolver/resolver.mjs");
  const { publicKey, privateKey } = await generateKeyPair("EdDSA");
  const publicJwk = await exportJWK(publicKey);
  let status = "active";
  let online = true;
  let clock = nowMs;
  let fetchCount = 0;
  const jwk = () => ({
    ...publicJwk,
    use: "sig",
    alg: "EdDSA",
    kid: "integrated-lifecycle-key",
    fep_status: status,
    fep_not_before: "2026-12-01T00:00:00Z",
    fep_not_after: "2027-01-01T00:00:00Z",
    ...(status === "revoked" ? { fep_revoked_at: new Date(clock).toISOString() } : {})
  });
  const resolver = createKeyResolver({
    now: () => clock,
    fetchImpl: async () => {
      fetchCount++;
      if (!online) throw new Error("simulated outage");
      return {
        status: 200,
        ok: true,
        headers: {
          get(name) {
            const values = {
              "content-type": "application/jwk-set+json",
              "cache-control": "max-age=1"
            };
            return values[name.toLowerCase()] ?? null;
          }
        },
        async text() { return JSON.stringify({ keys: [jwk()] }); }
      };
    }
  });

  const digest = createHash("sha256").update(canonicalize(record), "utf8").digest("base64url");
  const claims = {
    iss: participantOrigin,
    sub: record.id,
    publisher_id: record.publisher.id,
    record_digest: digest,
    revision: record.revision,
    iat: 1798286400,
    protocol: "aster-fep",
    protocol_version: "0.2"
  };
  const proofJws = await new CompactSign(Buffer.from(canonicalize(claims), "utf8"))
    .setProtectedHeader({ alg: "EdDSA", kid: "integrated-lifecycle-key", typ: "ASTER-FEP-RECORD-PROOF" })
    .sign(privateKey);
  const input = {
    record,
    proofJws,
    participantOrigin,
    jwksUrl: "/.well-known/aster-fep-jwks.json",
    resolver,
    now: () => clock
  };

  assert.equal((await verifyFepProof(input)).outcome, "valid");
  assert.equal(fetchCount, 1);

  status = "retired";
  clock += 1001;
  const retired = await verifyFepProof(input);
  assert.equal(retired.outcome, "valid");
  assert.equal(fetchCount, 2);

  status = "revoked";
  clock += 1001;
  const revoked = await verifyFepProof(input);
  assert.equal(revoked.outcome, "revoked_key");
  assert.equal(fetchCount, 3);

  online = false;
  clock += 1001;
  const unavailable = await verifyFepProof(input);
  assert.equal(unavailable.outcome, "unavailable");
  assert.equal(fetchCount, 4);
});
