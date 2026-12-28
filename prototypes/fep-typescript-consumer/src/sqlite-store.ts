import { DatabaseSync } from "node:sqlite";
import type { FepChange, HumanityRecord } from "./client.js";
import type { SyncTarget } from "./sync.js";

export type LocalRecordState = "active" | "withdrawn" | "removed";

export interface StoredRecord {
  participantId: string;
  key: string;
  id: string;
  type: HumanityRecord["type"];
  revision: number;
  status: string;
  visibility: HumanityRecord["visibility"];
  updatedAt: string;
  state: LocalRecordState;
  record: HumanityRecord | null;
  lastChangeSequence: number;
}

/**
 * SQLite-backed, participant-scoped local projection for the experimental
 * FEP change-feed consumer. Uses Node.js 22.5+'s built-in node:sqlite API.
 */
export class SqliteSyncStore {
  readonly database: DatabaseSync;

  constructor(database: DatabaseSync | string = ":memory:") {
    this.database = typeof database === "string" ? new DatabaseSync(database) : database;
    this.database.exec(`
      PRAGMA foreign_keys = ON;
      CREATE TABLE IF NOT EXISTS fep_local_records (
        participant_id TEXT NOT NULL,
        record_key TEXT NOT NULL,
        record_id TEXT NOT NULL,
        record_type TEXT NOT NULL,
        revision INTEGER NOT NULL,
        status TEXT NOT NULL,
        visibility TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('active', 'withdrawn', 'removed')),
        body_json TEXT,
        last_change_sequence INTEGER NOT NULL,
        PRIMARY KEY (participant_id, record_key)
      );
      CREATE TABLE IF NOT EXISTS fep_sync_checkpoints (
        participant_id TEXT PRIMARY KEY,
        checkpoint TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
  }

  getCheckpoint(participantId: string): string {
    this.assertParticipantId(participantId);
    const row = this.database.prepare(
      "SELECT checkpoint FROM fep_sync_checkpoints WHERE participant_id = ?"
    ).get(participantId) as { checkpoint: string } | undefined;
    return row?.checkpoint ?? "";
  }

  saveCheckpoint(participantId: string, checkpoint: string): void {
    this.assertParticipantId(participantId);
    if (typeof checkpoint !== "string") throw new TypeError("checkpoint must be a string");
    this.database.prepare(`
      INSERT INTO fep_sync_checkpoints (participant_id, checkpoint, updated_at)
      VALUES (?, ?, ?)
      ON CONFLICT(participant_id) DO UPDATE SET
        checkpoint = excluded.checkpoint, updated_at = excluded.updated_at
    `).run(participantId, checkpoint, new Date().toISOString());
  }

  /** Return a SyncTarget scoped to one participant origin/identity. */
  targetFor(participantId: string): SyncTarget {
    this.assertParticipantId(participantId);
    return {
      upsert: (key, record, change) => this.upsert(participantId, key, record, change),
      remove: (key, reason, change) => this.remove(participantId, key, reason, change)
    };
  }

  upsert(participantId: string, key: string, record: HumanityRecord, change: FepChange): void {
    this.assertParticipantId(participantId);
    const revision = record.revision ?? change.revision;
    const existing = this.readVersion(participantId, key);
    if (existing && (existing.last_change_sequence > change.sequence || existing.revision > revision)) return;

    this.database.prepare(`
      INSERT INTO fep_local_records
        (participant_id, record_key, record_id, record_type, revision, status, visibility,
         updated_at, state, body_json, last_change_sequence)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
      ON CONFLICT(participant_id, record_key) DO UPDATE SET
        record_id = excluded.record_id, record_type = excluded.record_type,
        revision = excluded.revision, status = excluded.status,
        visibility = excluded.visibility, updated_at = excluded.updated_at,
        state = 'active', body_json = excluded.body_json,
        last_change_sequence = excluded.last_change_sequence
    `).run(participantId, key, record.id, record.type, revision, record.status,
      record.visibility, record.updated_at, JSON.stringify(record), change.sequence);
  }

  remove(participantId: string, key: string, reason: "withdrawn" | "removed", change: FepChange): void {
    this.assertParticipantId(participantId);
    const existing = this.readVersion(participantId, key);
    if (existing && (existing.last_change_sequence > change.sequence || existing.revision > change.revision)) return;
    this.database.prepare(`
      INSERT INTO fep_local_records
        (participant_id, record_key, record_id, record_type, revision, status, visibility,
         updated_at, state, body_json, last_change_sequence)
      VALUES (?, ?, ?, ?, ?, ?, 'public', ?, ?, NULL, ?)
      ON CONFLICT(participant_id, record_key) DO UPDATE SET
        record_id = excluded.record_id, record_type = excluded.record_type,
        revision = excluded.revision, status = excluded.status,
        visibility = excluded.visibility, updated_at = excluded.updated_at,
        state = excluded.state, body_json = NULL,
        last_change_sequence = excluded.last_change_sequence
    `).run(participantId, key, change.id, change.type, change.revision, reason,
      change.updated_at, reason, change.sequence);
  }

  getRecord(participantId: string, key: string): StoredRecord | null {
    this.assertParticipantId(participantId);
    const row = this.database.prepare(`
      SELECT participant_id, record_key, record_id, record_type, revision, status,
             visibility, updated_at, state, body_json, last_change_sequence
      FROM fep_local_records WHERE participant_id = ? AND record_key = ?
    `).get(participantId, key) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      participantId: String(row.participant_id), key: String(row.record_key), id: String(row.record_id),
      type: row.record_type as HumanityRecord["type"], revision: Number(row.revision),
      status: String(row.status), visibility: row.visibility as HumanityRecord["visibility"],
      updatedAt: String(row.updated_at), state: row.state as LocalRecordState,
      record: typeof row.body_json === "string" ? JSON.parse(row.body_json) as HumanityRecord : null,
      lastChangeSequence: Number(row.last_change_sequence)
    };
  }

  listActive(participantId: string): StoredRecord[] {
    this.assertParticipantId(participantId);
    const rows = this.database.prepare(`
      SELECT record_key FROM fep_local_records
      WHERE participant_id = ? AND state = 'active'
      ORDER BY record_key
    `).all(participantId) as Array<{ record_key: string }>;
    return rows.map(({ record_key }) => this.getRecord(participantId, record_key)!).filter(Boolean);
  }

  close(): void {
    this.database.close();
  }

  private readVersion(participantId: string, key: string): { revision: number; last_change_sequence: number } | undefined {
    return this.database.prepare(`
      SELECT revision, last_change_sequence FROM fep_local_records
      WHERE participant_id = ? AND record_key = ?
    `).get(participantId, key) as { revision: number; last_change_sequence: number } | undefined;
  }

  private assertParticipantId(participantId: string): void {
    if (typeof participantId !== "string" || participantId.trim().length === 0) {
      throw new TypeError("participantId must be a non-empty string");
    }
  }
}
