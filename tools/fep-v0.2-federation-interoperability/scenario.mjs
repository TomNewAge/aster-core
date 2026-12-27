import { generateKeyPairSync } from "node:crypto";
import { createWitnessStatement, compareWitnessStatements } from "../fep-v0.2-witness-network/witness.mjs";

function validText(value) {
  return typeof value === "string" && value.trim().length > 0;
}
function makeWitness(witnessId) {
  const pair = generateKeyPairSync("ed25519");
  return {
    witnessId,
    privateKeyPem: pair.privateKey.export({ type: "pkcs8", format: "pem" }),
    publicKeyPem: pair.publicKey.export({ type: "spki", format: "pem" })
  };
}

/**
 * Run a synthetic 3-participant / 3-witness interoperability scenario.
 * This is a deterministic orchestration reference, not a network transport
 * or proof that the operators are institutionally independent.
 */
export function runThreeParticipantScenario({ participants, logId, checkpoint,
  observedAt, divergentWitnessId = null }) {
  if (!Array.isArray(participants) || participants.length !== 3 ||
      new Set(participants.map((p) => p?.participantId)).size !== 3 ||
      participants.some((p) => !validText(p?.participantId) ||
        !validText(p?.origin) || !validText(p?.witnessId)) ||
      !validText(logId) || !checkpoint || typeof checkpoint !== "object" ||
      !validText(observedAt) || !Number.isFinite(Date.parse(observedAt))) {
    return { outcome: "invalid", reason: "exactly_three_valid_participants_required" };
  }
  const witnessIds = participants.map((p) => p.witnessId);
  if (new Set(witnessIds).size !== 3) {
    return { outcome: "invalid", reason: "three_distinct_witnesses_required" };
  }

  const witnesses = participants.map((participant) => ({
    ...participant,
    ...makeWitness(participant.witnessId)
  }));
  const trustedWitnessKeys = Object.fromEntries(
    witnesses.map((w) => [w.witnessId, w.publicKeyPem])
  );
  const statements = witnesses.map((witness) => {
    const observedCheckpoint = divergentWitnessId === witness.witnessId
      ? { ...checkpoint, headHash: "f".repeat(64), checkpointHash: "e".repeat(64) }
      : checkpoint;
    return createWitnessStatement({
      witnessId: witness.witnessId,
      logId,
      checkpoint: observedCheckpoint,
      privateKeyPem: witness.privateKeyPem,
      observedAt
    });
  });
  if (statements.some((item) => item.outcome !== "accepted")) {
    return { outcome: "invalid", reason: "witness_statement_creation_failed" };
  }

  const comparison = compareWitnessStatements(
    statements.map((item) => item.statement), trustedWitnessKeys
  );
  return {
    outcome: comparison.outcome === "consistent" ? "consistent" : "conflict",
    participantCount: participants.length,
    witnessCount: witnesses.length,
    validWitnessStatements: comparison.validStatementCount,
    comparison,
    witnessDirectory: witnesses.map((w) => ({
      witnessId: w.witnessId,
      participantId: w.participantId,
      origin: w.origin,
      publicKeyPem: w.publicKeyPem
    })),
    statements: statements.map((item) => item.statement)
  };
}
