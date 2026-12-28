import type { FepClient } from "./client.js";
import { synchronizeChanges, type SyncResult } from "./sync.js";
import type { SqliteSyncStore } from "./sqlite-store.js";

export type SyncClient = Pick<FepClient, "listChanges" | "getRecord">;

export interface SyncParticipant {
  id: string;
  client: SyncClient;
}

export type ParticipantSyncResult =
  | { participantId: string; status: "success"; sync: SyncResult }
  | { participantId: string; status: "error"; error: string };

export interface CoordinatorOptions {
  limit?: number;
  maxPages?: number;
}

/**
 * Coordinates independent participant synchronizations.
 * A participant failure is isolated and does not prevent other participants
 * from completing. Checkpoints are committed only after that participant's
 * complete synchronization pass succeeds.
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

  async synchronizeParticipant(participantId: string, options: CoordinatorOptions = {}): Promise<ParticipantSyncResult> {
    const existingRun = this.inFlight.get(participantId);
    if (existingRun) return existingRun;
    const client = this.participants.get(participantId);
    if (!client) return { participantId, status: "error", error: "Participant is not registered" };

    const run = (async (): Promise<ParticipantSyncResult> => {
      try {
        const checkpoint = this.store.getCheckpoint(participantId);
        const sync = await synchronizeChanges(client, this.store.targetFor(participantId), checkpoint, options);
        this.store.saveCheckpoint(participantId, sync.checkpoint);
        return { participantId, status: "success", sync };
      } catch (error) {
        return {
          participantId,
          status: "error",
          error: error instanceof Error ? error.message : String(error)
        };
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
