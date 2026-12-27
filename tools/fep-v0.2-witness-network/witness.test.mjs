import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  createWitnessStatement, verifyWitnessStatement, compareWitnessStatements
} from "./witness.mjs";

function witness(id) {
  const pair = generateKeyPairSync("ed25519");
  return {
    id,
    privateKeyPem: pair.privateKey.export({ type: "pkcs8", format: "pem" }),
    publicKeyPem: pair.publicKey.export({ type: "spki", format: "pem" })
  };
}
const checkpoint = {
  version: 1, algorithm: "sha-256", entryCount: 12,
  headHash: "a".repeat(64), createdAt: "2026-12-27T02:00:00.000Z",
  checkpointHash: "b".repeat(64)
};
function statement(node, overrides = {}) {
  const result = createWitnessStatement({
    witnessId: node.id, logId: "node-a/audit",
    checkpoint, privateKeyPem: node.privateKeyPem,
    observedAt: "2026-12-27T02:01:00.000Z", ...overrides
  });
  assert.equal(result.outcome, "accepted");
  return result.statement;
}

test("creates and verifies a signed witness observation", () => {
  const node = witness("witness-a");
  const signed = statement(node);
  const result = verifyWitnessStatement(signed, { "witness-a": node.publicKeyPem });
  assert.equal(result.outcome, "valid");
  assert.equal(result.entryCount, 12);
});
test("rejects unknown witness keys", () => {
  const node = witness("witness-a");
  assert.equal(verifyWitnessStatement(statement(node), {}).outcome, "unknown_witness");
});
test("detects altered checkpoint data and signature", () => {
  const node = witness("witness-a");
  const signed = statement(node);
  const tampered = { ...signed, headHash: "c".repeat(64) };
  assert.equal(verifyWitnessStatement(tampered, {
    "witness-a": node.publicKeyPem
  }).reason, "witness_signature_mismatch");
});
test("detects conflicting heads for the same log and sequence", () => {
  const a = witness("witness-a");
  const b = witness("witness-b");
  const first = statement(a);
  const second = statement(b, {
    checkpoint: { ...checkpoint, headHash: "c".repeat(64), checkpointHash: "d".repeat(64) }
  });
  const result = compareWitnessStatements([first, second], {
    "witness-a": a.publicKeyPem, "witness-b": b.publicKeyPem
  });
  assert.equal(result.outcome, "conflict");
  assert.equal(result.conflicts.length, 1);
});
test("accepts independent witnesses agreeing on the same head", () => {
  const a = witness("witness-a");
  const b = witness("witness-b");
  const result = compareWitnessStatements([statement(a), statement(b)], {
    "witness-a": a.publicKeyPem, "witness-b": b.publicKeyPem
  });
  assert.equal(result.outcome, "consistent");
  assert.equal(result.validStatementCount, 2);
});
test("excludes untrusted or invalid statements from comparison", () => {
  const a = witness("witness-a");
  const signed = statement(a);
  const result = compareWitnessStatements([
    signed, { ...signed, witnessId: "unknown" }
  ], { "witness-a": a.publicKeyPem });
  assert.equal(result.outcome, "consistent");
  assert.equal(result.validStatementCount, 1);
  assert.equal(result.rejectedStatementCount, 1);
});
test("rejects malformed witness input", () => {
  const node = witness("witness-a");
  const result = createWitnessStatement({
    witnessId: "", logId: "node-a/audit", checkpoint,
    privateKeyPem: node.privateKeyPem, observedAt: "bad-date"
  });
  assert.equal(result.outcome, "invalid");
});
