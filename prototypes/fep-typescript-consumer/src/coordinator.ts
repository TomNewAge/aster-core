import type { FepClient } from "./client.js";
import { synchronizeChanges, type SyncResult } from "./sync.js";
import type { ParticipantHealth, SqliteSyncStore, SyncRunHistory } from "./sqlite-store.js";
import { buildFederationDiagnostics, type FederationDiagnostics, type ObservabilityOptions } from "./observability.js";

export type SyncClient = Pick<FepClient, "listChanges" | "getRecord">;

export interface SyncParticipant {
  id: string;
  client: SyncClient;
}

export type ParticipantSyncResult =
  | { participantId: string; status: "success"; sync: SyncResult }
  | { participantId: string; status: "error"; error: string; health: ParticipantHealth }
  | { participantId: string; status: "deferred"; retryAt: string; health: ParticipantHealth };

export interface CoordinatorOptions {
  limit?: number;
  maxPages?: number;
  /** Bypass a scheduled backoff (manual operator retry). */
  force?: boolean;
  baseRetryDelayMs?: number;
  maxRetryDelayMs?: number;
  /** Injectable clock for deterministic tests; defaults to Date.now. */
  now?: () => number;
}

/**
 * Coordinates independent participant synchronizations and records durable
 * health/retry state. It does not create timers or retry indefinitely.
 */
export class SyncCoordinator {
  private readonly participants = new Map<string, SyncClient>();
  private readonly inFlight = new Map<string, Promise<ParticipantSyncResult>>();

  constructor(private readonly store: SqliteSyncStore) {}

  register(participant: SyncParticipant): void {
    if (!participant.id.trim()) throw new TypeError("participant id must be non-empty");
    if (this.inFlight.has(participant.id)) throw new Error("Cannot replace a participant while synchronization is running");
    this.participants.set(participant.id, participant.client);
  }

  unregister(participantId: string): boolean {
    if (this.inFlight.has(participantId)) throw new Error("Cannot unregister a participant while synchronization is running");
    return this.participants.delete(participantId);
  }

  listParticipants(): string[] {
    return [...this.participants.keys()].sort();
  }

  getHealth(participantId: string): ParticipantHealth {
    return this.store.getHealth(participantId);
  }

  listHealth(): ParticipantHealth[] {
    return this.listParticipants().map((id) => this.store.getHealth(id));
  }

  getSyncHistory(participantId: string, limit = 100): SyncRunHistory[] {
    return this.store.listSyncHistory(participantId, limit);
  }

  getAppliedEvents(participantId: string, limit = 100) {
    return this.store.listAppliedEvents(participantId, limit);
  }


  registerParticipantKey(participantId: string, keyId: string, publicKeyPem: string, createdAt?: string) {
    return this.store.registerParticipantKey(participantId, keyId, publicKeyPem, createdAt);
  }

  revokeParticipantKey(participantId: string, keyId: string, revokedAt?: string) {
    return this.store.revokeParticipantKey(participantId, keyId, revokedAt);
  }

  listParticipantKeys(participantId: string) {
    return this.store.listParticipantKeys(participantId);
  }

  verifyParticipantSignature(participantId: string, keyId: string, payload: string, signatureBase64Url: string) {
    return this.store.verifyParticipantSignature(participantId, keyId, payload, signatureBase64Url);
  }

  verifyProjectionProvenance(participantId: string) {
    return this.store.verifyProjectionProvenance(participantId);
  }

  saveProvenanceCheck(participantId: string, checkedAt?: string) {
    return this.store.saveProvenanceCheck(participantId, checkedAt);
  }

  listProvenanceChecks(participantId: string, limit = 50) {
    return this.store.listProvenanceChecks(participantId, limit);
  }

  auditParticipant(participantId: string) {
    return this.store.auditParticipant(participantId);
  }

  saveIntegrityAudit(participantId: string, auditedAt?: string) {
    return this.store.saveIntegrityAudit(participantId, auditedAt);
  }

  listIntegrityAudits(participantId: string, limit = 50) {
    return this.store.listIntegrityAudits(participantId, limit);
  }

  diffIntegrityAudits(participantId: string) {
    return this.store.diffIntegrityAudits(participantId);
  }

  getSyncMetrics(since?: string) {
    return this.store.getSyncMetrics(since);
  }

  getDiagnostics(options: ObservabilityOptions = {}): FederationDiagnostics {
    const participantIds = this.listParticipants();
    const health = participantIds.map((id) => this.store.getHealth(id));
    return buildFederationDiagnostics(participantIds, health, options);
  }

  exportDiagnostics(options: ObservabilityOptions = {}): string {
    return JSON.stringify(this.getDiagnostics(options), null, 2);
  }

  async synchronizeParticipant(participantId: string, options: CoordinatorOptions = {}): Promise<ParticipantSyncResult> {
    const existingRun = this.inFlight.get(participantId);
    if (existingRun) return existingRun;
    const client = this.participants.get(participantId);
    if (!client) return { participantId, status: "error", error: "Participant is not registered",
      health: this.store.getHealth(participantId) };

    const now = options.now ?? Date.now;
    const baseDelay = options.baseRetryDelayMs ?? 1_000;
    const maxDelay = options.maxRetryDelayMs ?? 5 * 60_000;
    if (!Number.isFinite(baseDelay) || baseDelay < 0 || !Number.isFinite(maxDelay) || maxDelay < baseDelay) {
      throw new RangeError("retry delays must be finite, non-negative, and maxRetryDelayMs >= baseRetryDelayMs");
    }
    const previousHealth = this.store.getHealth(participantId);
    if (!options.force && previousHealth.nextRetryAt && Date.parse(previousHealth.nextRetryAt) > now()) {
      return { participantId, status: "deferred", retryAt: previousHealth.nextRetryAt, health: previousHealth };
    }

    const run = (async (): Promise<ParticipantSyncResult> => {
      const attemptedAt = new Date(now()).toISOString();
      try {
        const checkpoint = this.store.getCheckpoint(participantId);
        const sync = await synchronizeChanges(client, this.store.targetFor(participantId), checkpoint, {
          ...options,
          onEventApplied: ({ change, appliedAs, result }) => this.store.appendAppliedEvent(participantId, change, appliedAs, result, new Date(now()).toISOString())
        });
        const completedAt = new Date(now()).toISOString();
        this.store.saveCheckpoint(participantId, sync.checkpoint);
        this.store.recordSyncSuccess(participantId, completedAt, sync.eventsProcessed);
        this.store.appendSyncRun({ participantId, outcome: "success", startedAt: attemptedAt,
          finishedAt: completedAt, eventsProcessed: sync.eventsProcessed, error: null });
        return { participantId, status: "success", sync };
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        const failures = previousHealth.consecutiveFailures + 1;
        const delay = Math.min(maxDelay, baseDelay * 2 ** Math.min(failures - 1, 30));
        const retryAt = new Date(now() + delay).toISOString();
        const health = this.store.recordSyncFailure(participantId, attemptedAt, message, retryAt);
        this.store.appendSyncRun({ participantId, outcome: "error", startedAt: attemptedAt,
          finishedAt: new Date(now()).toISOString(), eventsProcessed: 0, error: message });
        return { participantId, status: "error", error: message, health };
      }
    })();
    this.inFlight.set(participantId, run);
    try {
      return await run;
    } finally {
      this.inFlight.delete(participantId);
    }
  }

  async synchronizeAll(options: CoordinatorOptions = {}): Promise<ParticipantSyncResult[]> {
    const ids = this.listParticipants();
    return Promise.all(ids.map((participantId) => this.synchronizeParticipant(participantId, options)));
  }
}
