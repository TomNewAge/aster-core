import test from "node:test";
import assert from "node:assert/strict";
import { buildFederationDiagnostics } from "./observability.js";
import type { ParticipantHealth } from "./sqlite-store.js";

function health(participantId: string, lastSuccessAt: string | null, consecutiveFailures = 0): ParticipantHealth {
  return {
    participantId, lastAttemptAt: lastSuccessAt, lastSuccessAt, consecutiveFailures,
    nextRetryAt: null, lastError: null, lastEventsProcessed: 4
  };
}

test("classifies healthy, degraded, offline and unknown participants", () => {
  const now = Date.parse("2026-12-28T10:00:00.000Z");
  const report = buildFederationDiagnostics(
    ["healthy", "stale", "offline", "new"],
    [
      health("healthy", "2026-12-28T09:55:00.000Z"),
      health("stale", "2026-12-28T09:00:00.000Z"),
      health("offline", null, 3)
    ],
    { now, freshnessThresholdMs: 15 * 60_000, offlineAfterFailures: 3 }
  );
  assert.deepEqual(report.participants.map((p) => [p.participantId, p.status]), [
    ["healthy", "healthy"], ["new", "unknown"], ["offline", "offline"], ["stale", "degraded"]
  ]);
  assert.equal(report.summary.registeredParticipants, 4);
  assert.equal(report.summary.healthy, 1);
  assert.equal(report.summary.degraded, 1);
  assert.equal(report.summary.offline, 1);
  assert.equal(report.summary.unknown, 1);
  assert.equal(report.summary.eventsProcessedInLastSuccessfulRuns, 8);
});

test("exports a deterministic JSON-compatible report and validates policy", () => {
  const report = buildFederationDiagnostics(["p"], [health("p", "2026-12-28T09:59:00.000Z")], {
    now: Date.parse("2026-12-28T10:00:00.000Z"), freshnessThresholdMs: 120_000
  });
  assert.equal(report.schema, "aster-fep-observability");
  assert.equal(JSON.parse(JSON.stringify(report)).summary.healthy, 1);
  assert.throws(() => buildFederationDiagnostics([], [], { offlineAfterFailures: 0 }), RangeError);
});
