import type { ParticipantHealth } from "./sqlite-store.js";

export type ParticipantHealthStatus = "healthy" | "degraded" | "offline" | "unknown";

export interface ParticipantDiagnostic {
  participantId: string;
  status: ParticipantHealthStatus;
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  freshnessAgeMs: number | null;
  consecutiveFailures: number;
  nextRetryAt: string | null;
  lastError: string | null;
  lastEventsProcessed: number;
}

export interface FederationDiagnostics {
  schema: "aster-fep-observability";
  schemaVersion: "0.1-alpha";
  generatedAt: string;
  policy: { freshnessThresholdMs: number; offlineAfterFailures: number };
  summary: {
    registeredParticipants: number;
    healthy: number;
    degraded: number;
    offline: number;
    unknown: number;
    eventsProcessedInLastSuccessfulRuns: number;
  };
  participants: ParticipantDiagnostic[];
}

export interface ObservabilityOptions {
  now?: number;
  freshnessThresholdMs?: number;
  offlineAfterFailures?: number;
}

export function buildFederationDiagnostics(
  participantIds: string[],
  healthRows: ParticipantHealth[],
  options: ObservabilityOptions = {}
): FederationDiagnostics {
  const now = options.now ?? Date.now();
  const freshnessThresholdMs = options.freshnessThresholdMs ?? 15 * 60_000;
  const offlineAfterFailures = options.offlineAfterFailures ?? 3;
  if (!Number.isFinite(now)) throw new RangeError("now must be a finite timestamp");
  if (!Number.isFinite(freshnessThresholdMs) || freshnessThresholdMs < 0) {
    throw new RangeError("freshnessThresholdMs must be finite and non-negative");
  }
  if (!Number.isInteger(offlineAfterFailures) || offlineAfterFailures < 1) {
    throw new RangeError("offlineAfterFailures must be a positive integer");
  }

  const healthById = new Map(healthRows.map((row) => [row.participantId, row]));
  const participants = [...participantIds].sort().map((participantId): ParticipantDiagnostic => {
    const health = healthById.get(participantId);
    if (!health || !health.lastSuccessAt) {
      return {
        participantId, status: health && health.consecutiveFailures >= offlineAfterFailures ? "offline" : "unknown",
        lastAttemptAt: health?.lastAttemptAt ?? null, lastSuccessAt: null, freshnessAgeMs: null,
        consecutiveFailures: health?.consecutiveFailures ?? 0, nextRetryAt: health?.nextRetryAt ?? null,
        lastError: health?.lastError ?? null, lastEventsProcessed: health?.lastEventsProcessed ?? 0
      };
    }
    const successTime = Date.parse(health.lastSuccessAt);
    const freshnessAgeMs = Number.isFinite(successTime) ? Math.max(0, now - successTime) : null;
    const status: ParticipantHealthStatus =
      health.consecutiveFailures >= offlineAfterFailures ? "offline" :
      freshnessAgeMs === null || freshnessAgeMs > freshnessThresholdMs ? "degraded" : "healthy";
    return {
      participantId, status, lastAttemptAt: health.lastAttemptAt, lastSuccessAt: health.lastSuccessAt,
      freshnessAgeMs, consecutiveFailures: health.consecutiveFailures, nextRetryAt: health.nextRetryAt,
      lastError: health.lastError, lastEventsProcessed: health.lastEventsProcessed
    };
  });

  const count = (status: ParticipantHealthStatus) => participants.filter((item) => item.status === status).length;
  return {
    schema: "aster-fep-observability", schemaVersion: "0.1-alpha",
    generatedAt: new Date(now).toISOString(),
    policy: { freshnessThresholdMs, offlineAfterFailures },
    summary: {
      registeredParticipants: participants.length,
      healthy: count("healthy"), degraded: count("degraded"), offline: count("offline"), unknown: count("unknown"),
      eventsProcessedInLastSuccessfulRuns: participants.reduce((total, item) => total + (item.lastSuccessAt === null ? 0 : item.lastEventsProcessed), 0)
    },
    participants
  };
}
