import test from "node:test";
import assert from "node:assert/strict";
import { evaluateVerificationProfile } from "./trust-profile.js";
import type { IdentityVerificationResult } from "./identity.js";
import type { SignedRecordVerificationResult } from "./signed-record.js";

const identityOk: IdentityVerificationResult = {
  valid: true, reason: "valid", participantId: "https://participant.example", keyId: "key-a"
};
const recordOk: SignedRecordVerificationResult = {
  valid: true, reason: "valid", participantId: "https://participant.example",
  keyId: "key-a", recordId: "https://participant.example/records/need/a", recordRevision: 1
};

test("reports unverified when no cryptographic evidence was checked", () => {
  const report = evaluateVerificationProfile({});
  assert.equal(report.status, "unverified");
  assert.equal(report.identity.reason, "not_checked");
  assert.equal(report.record.reason, "not_checked");
});

test("distinguishes identity key possession from record verification", () => {
  assert.equal(evaluateVerificationProfile({ identity: identityOk }).status, "identity_key_possession_verified");
  assert.equal(evaluateVerificationProfile({ record: recordOk }).status, "record_signature_and_integrity_verified");
  assert.equal(evaluateVerificationProfile({ identity: identityOk, record: recordOk }).status,
    "record_signature_and_integrity_verified");
});

test("any failed supplied verification makes the summary fail", () => {
  const report = evaluateVerificationProfile({
    identity: identityOk,
    record: { valid: false, reason: "digest_mismatch" }
  });
  assert.equal(report.status, "verification_failed");
  assert.equal(report.record.reason, "digest_mismatch");
  assert.ok(report.limitations.some(item => item.includes("does not establish")));
});
