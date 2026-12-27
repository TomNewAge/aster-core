import test from "node:test";
import assert from "node:assert/strict";
import { runThreeParticipantScenario } from "./scenario.mjs";

const participants = [
  { participantId: "org-a", origin: "https://a.example", witnessId: "witness-a" },
  { participantId: "org-b", origin: "https://b.example", witnessId: "witness-b" },
  { participantId: "org-c", origin: "https://c.example", witnessId: "witness-c" }
];
const checkpoint = {
  version: 1, algorithm: "sha-256", entryCount: 42,
  headHash: "a".repeat(64), checkpointHash: "b".repeat(64),
  createdAt: "2026-12-27T03:00:00.000Z"
};
const input = {
  participants, logId: "federation/demo/audit",
  checkpoint, observedAt: "2026-12-27T03:01:00.000Z"
};

test("three participants independently attest a consistent checkpoint", () => {
  const result = runThreeParticipantScenario(input);
  assert.equal(result.outcome, "consistent");
  assert.equal(result.participantCount, 3);
  assert.equal(result.witnessCount, 3);
  assert.equal(result.validWitnessStatements, 3);
});
test("detects one witness presenting a conflicting checkpoint head", () => {
  const result = runThreeParticipantScenario({
    ...input, divergentWitnessId: "witness-b"
  });
  assert.equal(result.outcome, "conflict");
  assert.equal(result.comparison.conflicts.length, 1);
});
test("rejects fewer than three participants", () => {
  assert.equal(runThreeParticipantScenario({
    ...input, participants: participants.slice(0, 2)
  }).outcome, "invalid");
});
test("rejects duplicate participant and witness identities", () => {
  assert.equal(runThreeParticipantScenario({
    ...input, participants: [participants[0], participants[0], participants[2]]
  }).reason, "exactly_three_valid_participants_required");
  assert.equal(runThreeParticipantScenario({
    ...input, participants: [participants[0], participants[1],
      { ...participants[2], witnessId: "witness-a" }]
  }).reason, "three_distinct_witnesses_required");
});

test("reports the exact competing witness identities", () => {
  const result = runThreeParticipantScenario({
    ...input, divergentWitnessId: "witness-c"
  });
  assert.equal(result.outcome, "conflict");
  assert.equal(result.comparison.validStatementCount, 3);
  assert.equal(result.comparison.conflicts[0].competingHeads.length, 2);
});
test("rejects malformed checkpoint and observation time", () => {
  assert.equal(runThreeParticipantScenario({
    ...input, checkpoint: { ...checkpoint, headHash: "not-a-hash" }
  }).outcome, "invalid");
  assert.equal(runThreeParticipantScenario({
    ...input, observedAt: "not-a-date"
  }).outcome, "invalid");
});
