import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import type { FepChange, HumanityRecord } from "./client.js";
import type { SyncTarget } from "./sync.js";

export type LocalRecordState = "active" | "withdrawn" | "removed";

export interface ParticipantHealth {
  participantId: string;
  lastAttemptAt: string | null;
  lastSuccessAt: string | null;
  consecutiveFailures: number;
  nextRetryAt: string | null;
  lastError: string | null;
  lastEventsProcessed: number;
}

export interface SyncRunHistory {
  participantId: string;
  outcome: "success" | "error";
  startedAt: string;
  finishedAt: string;
  eventsProcessed: number;
  error: string | null;
}

export interface AppliedEventHistory {
  participantId: string;
  sequence: number;
  key: string;
  recordId: string;
  recordType: HumanityRecord["type"];
  operation: FepChange["operation"];
  appliedAs: "upsert" | "withdrawn" | "removed";
  result: "applied" | "ignored_stale";
  revision: number;
  updatedAt: string;
  observedAt: string;
}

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
  sourceOperation: FepChange["operation"];
  observedAt: string;
  contentSha256: string | null;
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
        source_operation TEXT NOT NULL DEFAULT 'upsert',
        observed_at TEXT NOT NULL DEFAULT '',
        content_sha256 TEXT,
        PRIMARY KEY (participant_id, record_key)
      );
      CREATE TABLE IF NOT EXISTS fep_participant_health (
        participant_id TEXT PRIMARY KEY,
        last_attempt_at TEXT,
        last_success_at TEXT,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        next_retry_at TEXT,
        last_error TEXT,
        last_events_processed INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS fep_sync_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        participant_id TEXT NOT NULL,
        outcome TEXT NOT NULL CHECK (outcome IN ('success', 'error')),
        started_at TEXT NOT NULL,
        finished_at TEXT NOT NULL,
        events_processed INTEGER NOT NULL DEFAULT 0,
        error TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_fep_sync_history_participant_time
        ON fep_sync_history (participant_id, finished_at DESC);
      CREATE TABLE IF NOT EXISTS fep_applied_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        participant_id TEXT NOT NULL,
        sequence INTEGER NOT NULL,
        record_key TEXT NOT NULL,
        record_id TEXT NOT NULL,
        record_type TEXT NOT NULL,
        operation TEXT NOT NULL CHECK (operation IN ('upsert', 'withdrawn', 'removed')),
        applied_as TEXT NOT NULL CHECK (applied_as IN ('upsert', 'withdrawn', 'removed')),
        result TEXT NOT NULL DEFAULT 'applied' CHECK (result IN ('applied', 'ignored_stale')),
        revision INTEGER NOT NULL,
        updated_at TEXT NOT NULL,
        observed_at TEXT NOT NULL,
        UNIQUE (participant_id, sequence)
      );
      CREATE INDEX IF NOT EXISTS idx_fep_applied_events_participant_time
        ON fep_applied_events (participant_id, id DESC);
      CREATE TABLE IF NOT EXISTS fep_participant_keys (
        participant_id TEXT NOT NULL,
        key_id TEXT NOT NULL,
        algorithm TEXT NOT NULL CHECK (algorithm = 'Ed25519'),
        public_key_pem TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        PRIMARY KEY (participant_id, key_id)
      );
      CREATE INDEX IF NOT EXISTS idx_fep_participant_keys_status
        ON fep_participant_keys (participant_id, status);
      CREATE TABLE IF NOT EXISTS fep_recovery_authorities (
        participant_id TEXT NOT NULL,
        authority_id TEXT NOT NULL,
        public_key_pem TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        PRIMARY KEY (participant_id, authority_id)
      );
      CREATE TABLE IF NOT EXISTS fep_recovery_policies (
        participant_id TEXT NOT NULL,
        policy_version TEXT NOT NULL,
        threshold INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (participant_id, policy_version)
      );
      CREATE TABLE IF NOT EXISTS fep_policy_witnesses (
        participant_id TEXT NOT NULL,
        witness_id TEXT NOT NULL,
        public_key_pem TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        PRIMARY KEY (participant_id, witness_id)
      );
      CREATE TABLE IF NOT EXISTS fep_policy_witness_sets (
        participant_id TEXT NOT NULL,
        witness_set_version TEXT NOT NULL,
        threshold INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (participant_id, witness_set_version)
      );
      CREATE TABLE IF NOT EXISTS fep_policy_witness_set_members (
        participant_id TEXT NOT NULL,
        witness_set_version TEXT NOT NULL,
        witness_id TEXT NOT NULL,
        public_key_pem TEXT NOT NULL,
        PRIMARY KEY (participant_id, witness_set_version, witness_id),
        FOREIGN KEY (participant_id, witness_set_version)
          REFERENCES fep_policy_witness_sets(participant_id, witness_set_version)
      );
      CREATE TABLE IF NOT EXISTS fep_policy_transparency_log (
        participant_id TEXT NOT NULL,
        sequence INTEGER NOT NULL,
        event_type TEXT NOT NULL CHECK (event_type IN ('policy_bootstrap', 'policy_transition')),
        subject_sha256 TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        previous_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL,
        PRIMARY KEY (participant_id, sequence),
        UNIQUE (participant_id, entry_hash)
      );
      CREATE TABLE IF NOT EXISTS fep_transparency_checkpoints (
        participant_id TEXT NOT NULL,
        log_sequence INTEGER NOT NULL,
        log_head_hash TEXT NOT NULL,
        statement_json TEXT NOT NULL,
        attestation_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (participant_id, log_sequence)
      );
      CREATE TABLE IF NOT EXISTS fep_imported_transparency_checkpoints (
        participant_id TEXT NOT NULL,
        log_sequence INTEGER NOT NULL,
        log_head_hash TEXT NOT NULL,
        envelope_json TEXT NOT NULL,
        imported_at TEXT NOT NULL,
        PRIMARY KEY (participant_id, log_sequence)
      );
      CREATE TABLE IF NOT EXISTS fep_trusted_merkle_heads (
        participant_id TEXT PRIMARY KEY,
        tree_size INTEGER NOT NULL,
        log_head_hash TEXT NOT NULL,
        merkle_root TEXT NOT NULL,
        checkpoint_json TEXT NOT NULL,
        trusted_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS fep_merkle_head_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        participant_id TEXT NOT NULL,
        event_type TEXT NOT NULL CHECK (event_type IN ('accepted_genesis', 'accepted_extension', 'duplicate', 'rollback', 'fork', 'invalid_consistency', 'concurrent_update')),
        observed_tree_size INTEGER NOT NULL,
        observed_log_head_hash TEXT NOT NULL,
        observed_merkle_root TEXT NOT NULL,
        previous_tree_size INTEGER,
        previous_merkle_root TEXT,
        observed_at TEXT NOT NULL,
        detail TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_fep_merkle_head_events_participant
        ON fep_merkle_head_events (participant_id, id DESC);
      CREATE TABLE IF NOT EXISTS fep_recovery_policy_heads (
        participant_id TEXT PRIMARY KEY,
        active_policy_version TEXT NOT NULL,
        activated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS fep_recovery_policy_transitions (
        transition_sha256 TEXT PRIMARY KEY,
        participant_id TEXT NOT NULL,
        from_version TEXT NOT NULL,
        to_version TEXT NOT NULL,
        effective_at TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS fep_recovery_policy_authorities (
        participant_id TEXT NOT NULL,
        policy_version TEXT NOT NULL,
        authority_id TEXT NOT NULL,
        public_key_pem TEXT NOT NULL,
        PRIMARY KEY (participant_id, policy_version, authority_id),
        FOREIGN KEY (participant_id, policy_version)
          REFERENCES fep_recovery_policies(participant_id, policy_version)
      );
      CREATE TABLE IF NOT EXISTS fep_key_recoveries (
        recovery_id TEXT PRIMARY KEY,
        participant_id TEXT NOT NULL,
        old_key_id TEXT NOT NULL,
        new_key_id TEXT NOT NULL,
        statement_sha256 TEXT NOT NULL,
        applied_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_fep_key_recoveries_participant
        ON fep_key_recoveries (participant_id, applied_at DESC);
      CREATE TABLE IF NOT EXISTS fep_participant_key_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        participant_id TEXT NOT NULL,
        key_id TEXT NOT NULL,
        action TEXT NOT NULL CHECK (action IN ('registered', 'revoked', 'rotation_out', 'rotation_in')),
        occurred_at TEXT NOT NULL,
        reason TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_fep_participant_key_events_participant_time
        ON fep_participant_key_events (participant_id, id DESC);
      CREATE TABLE IF NOT EXISTS fep_provenance_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        participant_id TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        report_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_fep_provenance_checks_participant_time
        ON fep_provenance_checks (participant_id, id DESC);
      CREATE TABLE IF NOT EXISTS fep_integrity_audits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        participant_id TEXT NOT NULL,
        audited_at TEXT NOT NULL,
        report_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_fep_integrity_audits_participant_time
        ON fep_integrity_audits (participant_id, id DESC);
      CREATE TABLE IF NOT EXISTS fep_sync_checkpoints (
        participant_id TEXT PRIMARY KEY,
        checkpoint TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
    `);
    const recordColumns = this.database.prepare("PRAGMA table_info(fep_local_records)").all() as Array<{ name: string }>;
    if (!recordColumns.some(column => column.name === "source_operation")) this.database.exec("ALTER TABLE fep_local_records ADD COLUMN source_operation TEXT NOT NULL DEFAULT 'upsert'");
    if (!recordColumns.some(column => column.name === "observed_at")) this.database.exec("ALTER TABLE fep_local_records ADD COLUMN observed_at TEXT NOT NULL DEFAULT ''");
    if (!recordColumns.some(column => column.name === "content_sha256")) this.database.exec("ALTER TABLE fep_local_records ADD COLUMN content_sha256 TEXT");
    // Backward-compatible migration for databases created before result tracking.
    const eventColumns = this.database.prepare("PRAGMA table_info(fep_applied_events)").all() as Array<{ name: string }>;
    if (!eventColumns.some(column => column.name === "result")) {
      this.database.exec("ALTER TABLE fep_applied_events ADD COLUMN result TEXT NOT NULL DEFAULT 'applied' CHECK (result IN ('applied', 'ignored_stale'))");
    }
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

  getHealth(participantId: string): ParticipantHealth {
    this.assertParticipantId(participantId);
    const row = this.database.prepare(`
      SELECT last_attempt_at, last_success_at, consecutive_failures, next_retry_at,
             last_error, last_events_processed
      FROM fep_participant_health WHERE participant_id = ?
    `).get(participantId) as Record<string, unknown> | undefined;
    return {
      participantId,
      lastAttemptAt: row?.last_attempt_at == null ? null : String(row.last_attempt_at),
      lastSuccessAt: row?.last_success_at == null ? null : String(row.last_success_at),
      consecutiveFailures: row ? Number(row.consecutive_failures) : 0,
      nextRetryAt: row?.next_retry_at == null ? null : String(row.next_retry_at),
      lastError: row?.last_error == null ? null : String(row.last_error),
      lastEventsProcessed: row ? Number(row.last_events_processed) : 0
    };
  }

  listHealth(): ParticipantHealth[] {
    const rows = this.database.prepare(
      "SELECT participant_id FROM fep_participant_health ORDER BY participant_id"
    ).all() as Array<{ participant_id: string }>;
    return rows.map(({ participant_id }) => this.getHealth(participant_id));
  }

  recordSyncSuccess(participantId: string, at: string, eventsProcessed: number): void {
    this.assertParticipantId(participantId);
    this.database.prepare(`
      INSERT INTO fep_participant_health
        (participant_id, last_attempt_at, last_success_at, consecutive_failures,
         next_retry_at, last_error, last_events_processed)
      VALUES (?, ?, ?, 0, NULL, NULL, ?)
      ON CONFLICT(participant_id) DO UPDATE SET
        last_attempt_at = excluded.last_attempt_at,
        last_success_at = excluded.last_success_at,
        consecutive_failures = 0, next_retry_at = NULL,
        last_error = NULL, last_events_processed = excluded.last_events_processed
    `).run(participantId, at, at, eventsProcessed);
  }

  recordSyncFailure(participantId: string, at: string, error: string, nextRetryAt: string): ParticipantHealth {
    this.assertParticipantId(participantId);
    const failures = this.getHealth(participantId).consecutiveFailures + 1;
    this.database.prepare(`
      INSERT INTO fep_participant_health
        (participant_id, last_attempt_at, last_success_at, consecutive_failures,
         next_retry_at, last_error, last_events_processed)
      VALUES (?, ?, NULL, ?, ?, ?, 0)
      ON CONFLICT(participant_id) DO UPDATE SET
        last_attempt_at = excluded.last_attempt_at,
        consecutive_failures = excluded.consecutive_failures,
        next_retry_at = excluded.next_retry_at, last_error = excluded.last_error
    `).run(participantId, at, failures, nextRetryAt, error);
    return this.getHealth(participantId);
  }

  appendSyncRun(run: SyncRunHistory): void {
    this.assertParticipantId(run.participantId);
    this.database.prepare(`
      INSERT INTO fep_sync_history
        (participant_id, outcome, started_at, finished_at, events_processed, error)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(run.participantId, run.outcome, run.startedAt, run.finishedAt, run.eventsProcessed, run.error);
  }

  listSyncHistory(participantId: string, limit = 100): SyncRunHistory[] {
    this.assertParticipantId(participantId);
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
      throw new RangeError("history limit must be between 1 and 1000");
    }
    const rows = this.database.prepare(`
      SELECT participant_id, outcome, started_at, finished_at, events_processed, error
      FROM fep_sync_history WHERE participant_id = ?
      ORDER BY id DESC LIMIT ?
    `).all(participantId, limit) as Array<Record<string, unknown>>;
    return rows.map((row) => ({
      participantId: String(row.participant_id), outcome: row.outcome as "success" | "error",
      startedAt: String(row.started_at), finishedAt: String(row.finished_at),
      eventsProcessed: Number(row.events_processed), error: row.error == null ? null : String(row.error)
    }));
  }

  getSyncMetrics(since?: string): {
    windowStart: string | null;
    totals: { runs: number; successes: number; errors: number; eventsProcessed: number; averageDurationMs: number | null };
    participants: Array<{ participantId: string; runs: number; successes: number; errors: number; eventsProcessed: number; averageDurationMs: number | null; lastSuccessAt: string | null }>;
  } {
    if (since !== undefined && (!Number.isFinite(Date.parse(since)) || new Date(since).toISOString() !== since)) {
      throw new TypeError("since must be a valid ISO-8601 UTC timestamp");
    }
    const rows = this.database.prepare(`
      SELECT participant_id, outcome, started_at, finished_at, events_processed
      FROM fep_sync_history WHERE (? IS NULL OR finished_at >= ?)
      ORDER BY participant_id, id
    `).all(since ?? null, since ?? null) as Array<Record<string, unknown>>;
    const grouped = new Map<string, Array<Record<string, unknown>>>();
    for (const row of rows) {
      const id = String(row.participant_id);
      const group = grouped.get(id) ?? [];
      group.push(row);
      grouped.set(id, group);
    }
    const summarize = (items: Array<Record<string, unknown>>) => {
      const durations = items.map(row => Math.max(0, Date.parse(String(row.finished_at)) - Date.parse(String(row.started_at))));
      const successes = items.filter(row => row.outcome === "success");
      return {
        runs: items.length, successes: successes.length, errors: items.length - successes.length,
        eventsProcessed: items.reduce((sum, row) => sum + Number(row.events_processed), 0),
        averageDurationMs: durations.length ? Math.round(durations.reduce((sum, value) => sum + value, 0) / durations.length) : null,
        lastSuccessAt: successes.length ? String(successes[successes.length - 1].finished_at) : null
      };
    };
    const participants = [...grouped.entries()].sort(([a], [b]) => a.localeCompare(b))
      .map(([participantId, items]) => ({ participantId, ...summarize(items) }));
    const total = summarize(rows);
    return { windowStart: since ?? null,
      totals: { runs: total.runs, successes: total.successes, errors: total.errors,
        eventsProcessed: total.eventsProcessed, averageDurationMs: total.averageDurationMs },
      participants };
  }

  appendAppliedEvent(participantId: string, event: FepChange, appliedAs: AppliedEventHistory["appliedAs"], result: AppliedEventHistory["result"] = "applied", observedAt = new Date().toISOString()): void {
    this.assertParticipantId(participantId);
    this.database.prepare(`
      INSERT INTO fep_applied_events
        (participant_id, sequence, record_key, record_id, record_type, operation,
         applied_as, result, revision, updated_at, observed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(participant_id, sequence) DO NOTHING
    `).run(participantId, event.sequence, event.key, event.id, event.type, event.operation,
      appliedAs, result, event.revision, event.updated_at, observedAt);
  }

  listAppliedEvents(participantId: string, limit = 100): AppliedEventHistory[] {
    this.assertParticipantId(participantId);
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
      throw new RangeError("event limit must be between 1 and 1000");
    }
    const rows = this.database.prepare(`
      SELECT participant_id, sequence, record_key, record_id, record_type, operation,
             applied_as, result, revision, updated_at, observed_at
      FROM fep_applied_events WHERE participant_id = ?
      ORDER BY id DESC LIMIT ?
    `).all(participantId, limit) as Array<Record<string, unknown>>;
    return rows.map(row => ({
      participantId: String(row.participant_id), sequence: Number(row.sequence),
      key: String(row.record_key), recordId: String(row.record_id),
      recordType: row.record_type as HumanityRecord["type"],
      operation: row.operation as FepChange["operation"],
      appliedAs: row.applied_as as AppliedEventHistory["appliedAs"],
      result: row.result as AppliedEventHistory["result"],
      revision: Number(row.revision), updatedAt: String(row.updated_at),
      observedAt: String(row.observed_at)
    }));
  }


  auditParticipant(participantId: string): {
    participantId: string;
    checkpointPresent: boolean;
    journalEvents: number;
    latestJournalSequence: number | null;
    projectionRecords: number;
    projectionSequenceMismatches: number;
    findings: string[];
    limitations: string[];
  } {
    this.assertParticipantId(participantId);
    const checkpointPresent = this.getCheckpoint(participantId).length > 0;
    const journal = this.database.prepare(
      "SELECT sequence, record_key FROM fep_applied_events WHERE participant_id = ? AND result = 'applied' ORDER BY sequence"
    ).all(participantId) as Array<{ sequence: number; record_key: string }>;
    const projections = this.database.prepare(
      "SELECT record_key, last_change_sequence FROM fep_local_records WHERE participant_id = ?"
    ).all(participantId) as Array<{ record_key: string; last_change_sequence: number }>;
    const projectionByKey = new Map(projections.map(row => [row.record_key, Number(row.last_change_sequence)]));
    let mismatches = 0;
    for (const event of journal) {
      const projectionSequence = projectionByKey.get(event.record_key);
      if (projectionSequence === undefined || projectionSequence < Number(event.sequence)) mismatches += 1;
    }
    const findings: string[] = [];
    if (journal.length > 0 && !checkpointPresent) findings.push("journal_without_checkpoint");
    if (mismatches > 0) findings.push("journal_projection_sequence_mismatch");
    return {
      participantId, checkpointPresent, journalEvents: journal.length,
      latestJournalSequence: journal.length ? Number(journal[journal.length - 1].sequence) : null,
      projectionRecords: projections.length, projectionSequenceMismatches: mismatches, findings,
      limitations: [
        "Opaque checkpoints cannot be decoded or compared numerically with source sequences.",
        "The audit cannot prove that the remote change feed omitted no events.",
        "A projection sequence newer than a journal row is valid and is not reported as a mismatch."
      ]
    };
  }


  verifyProjectionProvenance(participantId: string): {
    participantId: string;
    checked: number;
    verified: number;
    mismatches: number;
    legacyWithoutDigest: number;
    findings: Array<{ key: string; status: "verified" | "digest_mismatch" | "missing_digest" | "tombstone_digest_present" }>; 
  } {
    this.assertParticipantId(participantId);
    const rows = this.database.prepare("SELECT record_key, state, body_json, content_sha256 FROM fep_local_records WHERE participant_id = ? ORDER BY record_key").all(participantId) as Array<{ record_key: string; state: string; body_json: string | null; content_sha256: string | null }>;
    const findings: Array<{ key: string; status: "verified" | "digest_mismatch" | "missing_digest" | "tombstone_digest_present" }> = [];
    for (const row of rows) {
      if (row.state !== "active") {
        if (row.content_sha256 !== null) findings.push({ key: row.record_key, status: "tombstone_digest_present" });
        continue;
      }
      if (row.content_sha256 === null || row.body_json === null) {
        findings.push({ key: row.record_key, status: "missing_digest" });
        continue;
      }
      const actual = createHash("sha256").update(row.body_json, "utf8").digest("hex");
      findings.push({ key: row.record_key, status: actual === row.content_sha256 ? "verified" : "digest_mismatch" });
    }
    return { participantId, checked: rows.length, verified: findings.filter(item => item.status === "verified").length,
      mismatches: findings.filter(item => item.status === "digest_mismatch" || item.status === "tombstone_digest_present").length,
      legacyWithoutDigest: findings.filter(item => item.status === "missing_digest").length, findings };
  }



  registerParticipantKey(participantId: string, keyId: string, publicKeyPem: string, createdAt = new Date().toISOString()): void {
    this.assertParticipantId(participantId);
    if (typeof keyId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(keyId)) throw new TypeError("keyId must be 1-128 safe identifier characters");
    if (typeof publicKeyPem !== "string" || publicKeyPem.length > 16_384) throw new TypeError("publicKeyPem must be a PEM string no longer than 16384 characters");
    const key = createPublicKey(publicKeyPem);
    if (key.asymmetricKeyType !== "ed25519") throw new TypeError("only Ed25519 public keys are supported");
    if (!Number.isFinite(Date.parse(createdAt))) throw new TypeError("createdAt must be a valid timestamp");
    this.database.exec("BEGIN IMMEDIATE");
    try {
      this.database.prepare("INSERT INTO fep_participant_keys (participant_id, key_id, algorithm, public_key_pem, status, created_at, revoked_at) VALUES (?, ?, 'Ed25519', ?, 'active', ?, NULL)")
        .run(participantId, keyId, publicKeyPem, createdAt);
      this.database.prepare("INSERT INTO fep_participant_key_events (participant_id, key_id, action, occurred_at, reason) VALUES (?, ?, 'registered', ?, NULL)")
        .run(participantId, keyId, createdAt);
      this.database.exec("COMMIT");
    } catch (error) {
      this.database.exec("ROLLBACK");
      throw error;
    }
  }

  revokeParticipantKey(participantId: string, keyId: string, revokedAt = new Date().toISOString(), reason = "operator_revocation"): boolean {
    this.assertParticipantId(participantId);
    if (!Number.isFinite(Date.parse(revokedAt))) throw new TypeError("revokedAt must be a valid timestamp");
    if (typeof reason !== "string" || !reason.trim() || reason.length > 500) throw new TypeError("reason must be 1-500 characters");
    this.database.exec("BEGIN IMMEDIATE");
    try {
      const result = this.database.prepare("UPDATE fep_participant_keys SET status = 'revoked', revoked_at = ? WHERE participant_id = ? AND key_id = ? AND status = 'active'")
        .run(revokedAt, participantId, keyId);
      if (Number(result.changes) === 1) {
        this.database.prepare("INSERT INTO fep_participant_key_events (participant_id, key_id, action, occurred_at, reason) VALUES (?, ?, 'revoked', ?, ?)")
          .run(participantId, keyId, revokedAt, reason);
      }
      this.database.exec("COMMIT");
      return Number(result.changes) === 1;
    } catch (error) {
      this.database.exec("ROLLBACK");
      throw error;
    }
  }

  rotateParticipantKey(
    participantId: string, oldKeyId: string, newKeyId: string, newPublicKeyPem: string,
    effectiveAt = new Date().toISOString(), reason = "scheduled_rotation"
  ): void {
    this.assertParticipantId(participantId);
    if (oldKeyId === newKeyId) throw new TypeError("new key ID must differ from old key ID");
    if (!Number.isFinite(Date.parse(effectiveAt))) throw new TypeError("effectiveAt must be a valid timestamp");
    if (typeof reason !== "string" || !reason.trim() || reason.length > 500) throw new TypeError("reason must be 1-500 characters");
    if (typeof newKeyId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(newKeyId)) throw new TypeError("newKeyId must be 1-128 safe identifier characters");
    if (typeof newPublicKeyPem !== "string" || newPublicKeyPem.length > 16_384) throw new TypeError("newPublicKeyPem must be a PEM string no longer than 16384 characters");
    const key = createPublicKey(newPublicKeyPem);
    if (key.asymmetricKeyType !== "ed25519") throw new TypeError("only Ed25519 public keys are supported");
    this.database.exec("BEGIN IMMEDIATE");
    try {
      const old = this.database.prepare("SELECT status FROM fep_participant_keys WHERE participant_id = ? AND key_id = ?")
        .get(participantId, oldKeyId) as { status: string } | undefined;
      if (!old || old.status !== "active") throw new Error("old participant key must exist and be active");
      this.database.prepare("INSERT INTO fep_participant_keys (participant_id, key_id, algorithm, public_key_pem, status, created_at, revoked_at) VALUES (?, ?, 'Ed25519', ?, 'active', ?, NULL)")
        .run(participantId, newKeyId, newPublicKeyPem, effectiveAt);
      this.database.prepare("UPDATE fep_participant_keys SET status = 'revoked', revoked_at = ? WHERE participant_id = ? AND key_id = ?")
        .run(effectiveAt, participantId, oldKeyId);
      const event = this.database.prepare("INSERT INTO fep_participant_key_events (participant_id, key_id, action, occurred_at, reason) VALUES (?, ?, ?, ?, ?)");
      event.run(participantId, oldKeyId, "rotation_out", effectiveAt, reason);
      event.run(participantId, newKeyId, "rotation_in", effectiveAt, reason);
      this.database.exec("COMMIT");
    } catch (error) {
      this.database.exec("ROLLBACK");
      throw error;
    }
  }

  registerRecoveryAuthority(participantId: string, authorityId: string, publicKeyPem: string, createdAt = new Date().toISOString()): void {
    this.assertParticipantId(participantId);
    if (typeof authorityId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(authorityId)) throw new TypeError("authorityId is invalid");
    if (typeof createdAt !== "string" || !Number.isFinite(Date.parse(createdAt)) || new Date(createdAt).toISOString() !== createdAt) throw new TypeError("createdAt must be canonical UTC");
    if (typeof publicKeyPem !== "string" || publicKeyPem.length > 16_384) throw new TypeError("publicKeyPem is invalid");
    const key = createPublicKey(publicKeyPem);
    if (key.asymmetricKeyType !== "ed25519") throw new TypeError("only Ed25519 authority keys are supported");
    this.database.prepare("INSERT INTO fep_recovery_authorities (participant_id,authority_id,public_key_pem,status,created_at,revoked_at) VALUES (?, ?, ?, 'active', ?, NULL)")
      .run(participantId,authorityId,publicKeyPem,createdAt);
  }

  revokeRecoveryAuthority(participantId: string, authorityId: string, revokedAt = new Date().toISOString()): boolean {
    this.assertParticipantId(participantId);
    if (!Number.isFinite(Date.parse(revokedAt)) || new Date(revokedAt).toISOString() !== revokedAt) throw new TypeError("revokedAt must be canonical UTC");
    const result = this.database.prepare("UPDATE fep_recovery_authorities SET status='revoked',revoked_at=? WHERE participant_id=? AND authority_id=? AND status='active'")
      .run(revokedAt,participantId,authorityId);
    return Number(result.changes) === 1;
  }

  createRecoveryPolicy(participantId: string, policyVersion: string, threshold: number, authorityIds: string[], createdAt = new Date().toISOString()): void {
    this.assertParticipantId(participantId);
    if (typeof policyVersion !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(policyVersion)) throw new TypeError("policyVersion is invalid");
    if (!Array.isArray(authorityIds) || authorityIds.length === 0 || new Set(authorityIds).size !== authorityIds.length ||
      !Number.isInteger(threshold) || threshold < 1 || threshold > authorityIds.length) throw new TypeError("policy threshold or authority set is invalid");
    if (!Number.isFinite(Date.parse(createdAt)) || new Date(createdAt).toISOString() !== createdAt) throw new TypeError("createdAt must be canonical UTC");
    this.database.exec("BEGIN IMMEDIATE");
    try {
      this.database.prepare("INSERT INTO fep_recovery_policies (participant_id,policy_version,threshold,created_at) VALUES (?, ?, ?, ?)")
        .run(participantId,policyVersion,threshold,createdAt);
      const insert = this.database.prepare("INSERT INTO fep_recovery_policy_authorities (participant_id,policy_version,authority_id,public_key_pem) VALUES (?, ?, ?, ?)");
      for (const id of authorityIds) {
        const row = this.database.prepare("SELECT public_key_pem FROM fep_recovery_authorities WHERE participant_id=? AND authority_id=? AND status='active'")
          .get(participantId,id) as {public_key_pem:string} | undefined;
        if (!row) throw new Error("policy authority must exist and be active: "+id);
        insert.run(participantId,policyVersion,id,row.public_key_pem);
      }
      this.database.exec("COMMIT");
    } catch (error) { this.database.exec("ROLLBACK"); throw error; }
  }

  private appendPolicyTransparencyEntry(participantId:string,eventType:"policy_bootstrap"|"policy_transition",subjectSha256:string,occurredAt:string):void {
    const prior=this.database.prepare("SELECT sequence,entry_hash FROM fep_policy_transparency_log WHERE participant_id=? ORDER BY sequence DESC LIMIT 1")
      .get(participantId) as {sequence:number;entry_hash:string}|undefined;
    const sequence=prior?Number(prior.sequence)+1:1;
    const previousHash=prior?.entry_hash??"0".repeat(64);
    const canonical=JSON.stringify({participant_id:participantId,sequence,event_type:eventType,subject_sha256:subjectSha256,occurred_at:occurredAt,previous_hash:previousHash});
    const entryHash=createHash("sha256").update(canonical,"utf8").digest("hex");
    this.database.prepare("INSERT INTO fep_policy_transparency_log (participant_id,sequence,event_type,subject_sha256,occurred_at,previous_hash,entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run(participantId,sequence,eventType,subjectSha256,occurredAt,previousHash,entryHash);
  }

  listPolicyTransparencyLog(participantId:string):Array<{sequence:number;eventType:"policy_bootstrap"|"policy_transition";subjectSha256:string;occurredAt:string;previousHash:string;entryHash:string}> {
    this.assertParticipantId(participantId);
    const rows=this.database.prepare("SELECT sequence,event_type,subject_sha256,occurred_at,previous_hash,entry_hash FROM fep_policy_transparency_log WHERE participant_id=? ORDER BY sequence")
      .all(participantId) as Array<Record<string,unknown>>;
    return rows.map(row=>({sequence:Number(row.sequence),eventType:row.event_type as "policy_bootstrap"|"policy_transition",subjectSha256:String(row.subject_sha256),
      occurredAt:String(row.occurred_at),previousHash:String(row.previous_hash),entryHash:String(row.entry_hash)}));
  }

  verifyPolicyTransparencyLog(participantId:string):{valid:boolean;entries:number;reason:"valid"|"sequence_gap"|"previous_hash_mismatch"|"entry_hash_mismatch"} {
    const rows=this.listPolicyTransparencyLog(participantId);
    let previousHash="0".repeat(64),expectedSequence=1;
    for(const row of rows){
      if(row.sequence!==expectedSequence)return {valid:false,entries:rows.length,reason:"sequence_gap"};
      if(row.previousHash!==previousHash)return {valid:false,entries:rows.length,reason:"previous_hash_mismatch"};
      const canonical=JSON.stringify({participant_id:participantId,sequence:row.sequence,event_type:row.eventType,
        subject_sha256:row.subjectSha256,occurred_at:row.occurredAt,previous_hash:row.previousHash});
      const calculated=createHash("sha256").update(canonical,"utf8").digest("hex");
      if(calculated!==row.entryHash)return {valid:false,entries:rows.length,reason:"entry_hash_mismatch"};
      previousHash=row.entryHash;expectedSequence++;
    }
    return {valid:true,entries:rows.length,reason:"valid"};
  }

  saveTransparencyCheckpoint(participantId:string,logSequence:number,logHeadHash:string,statementJson:string,attestationJson:string,createdAt=new Date().toISOString()):{saved:boolean} {
    this.assertParticipantId(participantId);
    if(!Number.isSafeInteger(logSequence)||logSequence<1||!/^[a-f0-9]{64}$/.test(logHeadHash)||
      typeof statementJson!=="string"||typeof attestationJson!=="string"||
      !Number.isFinite(Date.parse(createdAt))||new Date(createdAt).toISOString()!==createdAt) throw new TypeError("invalid transparency checkpoint");
    const log=this.listPolicyTransparencyLog(participantId);
    const head=log[log.length-1];
    if(!head||head.sequence!==logSequence||head.entryHash!==logHeadHash) throw new Error("checkpoint does not match current transparency log head");
    const prior=this.database.prepare("SELECT log_head_hash,statement_json,attestation_json FROM fep_transparency_checkpoints WHERE participant_id=? AND log_sequence=?")
      .get(participantId,logSequence) as {log_head_hash:string;statement_json:string;attestation_json:string}|undefined;
    if(prior){
      if(prior.log_head_hash!==logHeadHash||prior.statement_json!==statementJson||prior.attestation_json!==attestationJson) throw new Error("conflicting checkpoint already exists for log sequence");
      return {saved:false};
    }
    this.database.prepare("INSERT INTO fep_transparency_checkpoints (participant_id,log_sequence,log_head_hash,statement_json,attestation_json,created_at) VALUES (?, ?, ?, ?, ?, ?)")
      .run(participantId,logSequence,logHeadHash,statementJson,attestationJson,createdAt);
    return {saved:true};
  }

  getTransparencyCheckpoint(participantId:string,logSequence:number):{participantId:string;logSequence:number;logHeadHash:string;statementJson:string;attestationJson:string;createdAt:string}|null {
    this.assertParticipantId(participantId);
    const row=this.database.prepare("SELECT log_sequence,log_head_hash,statement_json,attestation_json,created_at FROM fep_transparency_checkpoints WHERE participant_id=? AND log_sequence=?")
      .get(participantId,logSequence) as Record<string,unknown>|undefined;
    return row?{participantId,logSequence:Number(row.log_sequence),logHeadHash:String(row.log_head_hash),
      statementJson:String(row.statement_json),attestationJson:String(row.attestation_json),createdAt:String(row.created_at)}:null;
  }

  listTransparencyCheckpoints(participantId:string):Array<{participantId:string;logSequence:number;logHeadHash:string;statementJson:string;attestationJson:string;createdAt:string}> {
    this.assertParticipantId(participantId);
    const rows=this.database.prepare("SELECT log_sequence,log_head_hash,statement_json,attestation_json,created_at FROM fep_transparency_checkpoints WHERE participant_id=? ORDER BY log_sequence")
      .all(participantId) as Array<Record<string,unknown>>;
    return rows.map(row=>({participantId,logSequence:Number(row.log_sequence),logHeadHash:String(row.log_head_hash),
      statementJson:String(row.statement_json),attestationJson:String(row.attestation_json),createdAt:String(row.created_at)}));
  }

  saveImportedTransparencyCheckpoint(participantId:string,logSequence:number,logHeadHash:string,envelopeJson:string,importedAt=new Date().toISOString()):{saved:boolean} {
    this.assertParticipantId(participantId);
    if(!Number.isSafeInteger(logSequence)||logSequence<1||!/^[a-f0-9]{64}$/.test(logHeadHash)||
      typeof envelopeJson!=="string"||!Number.isFinite(Date.parse(importedAt))||new Date(importedAt).toISOString()!==importedAt)
      throw new TypeError("invalid imported transparency checkpoint");
    const prior=this.database.prepare("SELECT log_head_hash,envelope_json FROM fep_imported_transparency_checkpoints WHERE participant_id=? AND log_sequence=?")
      .get(participantId,logSequence) as {log_head_hash:string;envelope_json:string}|undefined;
    if(prior){
      if(prior.log_head_hash!==logHeadHash||prior.envelope_json!==envelopeJson)throw new Error("conflicting imported checkpoint for participant sequence");
      return {saved:false};
    }
    this.database.prepare("INSERT INTO fep_imported_transparency_checkpoints (participant_id,log_sequence,log_head_hash,envelope_json,imported_at) VALUES (?, ?, ?, ?, ?)")
      .run(participantId,logSequence,logHeadHash,envelopeJson,importedAt);
    return {saved:true};
  }

  getImportedTransparencyCheckpoint(participantId:string,logSequence:number):{
    participantId:string;logSequence:number;logHeadHash:string;envelopeJson:string;importedAt:string
  }|null {
    this.assertParticipantId(participantId);
    const row=this.database.prepare("SELECT log_sequence,log_head_hash,envelope_json,imported_at FROM fep_imported_transparency_checkpoints WHERE participant_id=? AND log_sequence=?")
      .get(participantId,logSequence) as Record<string,unknown>|undefined;
    return row?{participantId,logSequence:Number(row.log_sequence),logHeadHash:String(row.log_head_hash),
      envelopeJson:String(row.envelope_json),importedAt:String(row.imported_at)}:null;
  }

  initializeRecoveryPolicyHead(participantId: string, policyVersion: string, bootstrapSha256: string, activatedAt: string): { applied: boolean } {
    this.assertParticipantId(participantId);
    if (!/^[a-f0-9]{64}$/.test(bootstrapSha256) || !Number.isFinite(Date.parse(activatedAt)) ||
        new Date(activatedAt).toISOString() !== activatedAt) throw new TypeError("bootstrap digest or activation time is invalid");
    this.database.exec("BEGIN IMMEDIATE");
    try {
      const policy=this.database.prepare("SELECT 1 AS found FROM fep_recovery_policies WHERE participant_id=? AND policy_version=?")
        .get(participantId,policyVersion) as {found:number}|undefined;
      if(!policy) throw new Error("bootstrap policy does not exist");
      const prior=this.database.prepare("SELECT active_policy_version FROM fep_recovery_policy_heads WHERE participant_id=?")
        .get(participantId) as {active_policy_version:string}|undefined;
      if(prior) throw new Error("recovery policy head is already initialized");
      this.database.prepare("INSERT INTO fep_recovery_policy_heads (participant_id,active_policy_version,activated_at) VALUES (?, ?, ?)")
        .run(participantId,policyVersion,activatedAt);
      this.database.prepare("INSERT INTO fep_recovery_policy_transitions (transition_sha256,participant_id,from_version,to_version,effective_at,applied_at) VALUES (?, ?, ?, ?, ?, ?)")
        .run(bootstrapSha256,participantId,"__genesis__",policyVersion,activatedAt,activatedAt);
      this.appendPolicyTransparencyEntry(participantId,"policy_bootstrap",bootstrapSha256,activatedAt);
      this.database.exec("COMMIT");
      return {applied:true};
    } catch(error) { this.database.exec("ROLLBACK"); throw error; }
  }

  registerPolicyWitness(participantId:string,witnessId:string,publicKeyPem:string,createdAt=new Date().toISOString()):void {
    this.assertParticipantId(participantId);
    if(!/^[A-Za-z0-9._:-]{1,128}$/.test(witnessId)||!Number.isFinite(Date.parse(createdAt))||new Date(createdAt).toISOString()!==createdAt) throw new TypeError("witness ID or timestamp is invalid");
    const key=createPublicKey(publicKeyPem);if(key.asymmetricKeyType!=="ed25519")throw new TypeError("policy witness keys must be Ed25519");
    this.database.prepare("INSERT INTO fep_policy_witnesses (participant_id,witness_id,public_key_pem,status,created_at,revoked_at) VALUES (?, ?, ?, 'active', ?, NULL)")
      .run(participantId,witnessId,publicKeyPem,createdAt);
  }

  revokePolicyWitness(participantId:string,witnessId:string,revokedAt=new Date().toISOString()):boolean {
    this.assertParticipantId(participantId);
    if(!Number.isFinite(Date.parse(revokedAt))||new Date(revokedAt).toISOString()!==revokedAt)throw new TypeError("revocation time must be canonical UTC");
    const result=this.database.prepare("UPDATE fep_policy_witnesses SET status='revoked',revoked_at=? WHERE participant_id=? AND witness_id=? AND status='active'")
      .run(revokedAt,participantId,witnessId);
    return Number(result.changes)===1;
  }

  createPolicyWitnessSet(participantId:string,version:string,threshold:number,witnessIds:string[],createdAt=new Date().toISOString()):void {
    this.assertParticipantId(participantId);
    if(!/^[A-Za-z0-9._:-]{1,128}$/.test(version)||!Array.isArray(witnessIds)||witnessIds.length===0||
      new Set(witnessIds).size!==witnessIds.length||!Number.isInteger(threshold)||threshold<1||threshold>witnessIds.length||
      !Number.isFinite(Date.parse(createdAt))||new Date(createdAt).toISOString()!==createdAt)throw new TypeError("witness set definition is invalid");
    this.database.exec("BEGIN IMMEDIATE");
    try{
      this.database.prepare("INSERT INTO fep_policy_witness_sets (participant_id,witness_set_version,threshold,created_at) VALUES (?, ?, ?, ?)")
        .run(participantId,version,threshold,createdAt);
      const insert=this.database.prepare("INSERT INTO fep_policy_witness_set_members (participant_id,witness_set_version,witness_id,public_key_pem) VALUES (?, ?, ?, ?)");
      for(const id of witnessIds){
        const row=this.database.prepare("SELECT public_key_pem FROM fep_policy_witnesses WHERE participant_id=? AND witness_id=? AND status='active'")
          .get(participantId,id) as {public_key_pem:string}|undefined;
        if(!row)throw new Error("witness must exist and be active: "+id);
        insert.run(participantId,version,id,row.public_key_pem);
      }
      this.database.exec("COMMIT");
    }catch(error){this.database.exec("ROLLBACK");throw error;}
  }

  getPolicyWitnessSet(participantId:string,version:string):{threshold:number;witnesses:Array<{witness_id:string;public_key_pem:string}>}|null {
    this.assertParticipantId(participantId);
    const row=this.database.prepare("SELECT threshold FROM fep_policy_witness_sets WHERE participant_id=? AND witness_set_version=?")
      .get(participantId,version) as {threshold:number}|undefined;
    if(!row)return null;
    const witnesses=this.database.prepare("SELECT witness_id,public_key_pem FROM fep_policy_witness_set_members WHERE participant_id=? AND witness_set_version=? ORDER BY witness_id")
      .all(participantId,version) as Array<{witness_id:string;public_key_pem:string}>;
    return {threshold:Number(row.threshold),witnesses};
  }

  getActiveRecoveryPolicyVersion(participantId: string): string | null {
    this.assertParticipantId(participantId);
    const row = this.database.prepare("SELECT active_policy_version FROM fep_recovery_policy_heads WHERE participant_id=?")
      .get(participantId) as {active_policy_version:string} | undefined;
    return row?.active_policy_version ?? null;
  }

  activateRecoveryPolicyTransition(participantId: string, fromVersion: string, toVersion: string,
    transitionSha256: string, effectiveAt: string, appliedAt = new Date().toISOString()): {applied:boolean;transitionSha256:string} {
    this.assertParticipantId(participantId);
    if (!/^[a-f0-9]{64}$/.test(transitionSha256) || !Number.isFinite(Date.parse(effectiveAt)) ||
        !Number.isFinite(Date.parse(appliedAt)) || Date.parse(appliedAt) < Date.parse(effectiveAt)) {
      throw new TypeError("transition digest or activation timestamps are invalid");
    }
    this.database.exec("BEGIN IMMEDIATE");
    try {
      const prior=this.database.prepare("SELECT participant_id,from_version,to_version FROM fep_recovery_policy_transitions WHERE transition_sha256=?")
        .get(transitionSha256) as {participant_id:string;from_version:string;to_version:string}|undefined;
      if (prior) {
        if (prior.participant_id!==participantId || prior.from_version!==fromVersion || prior.to_version!==toVersion) throw new Error("transition digest conflicts with prior transition");
        this.database.exec("COMMIT");
        return {applied:false,transitionSha256};
      }
      const head=this.database.prepare("SELECT active_policy_version FROM fep_recovery_policy_heads WHERE participant_id=?")
        .get(participantId) as {active_policy_version:string}|undefined;
      if (!head || head.active_policy_version!==fromVersion) throw new Error("transition does not start from the currently active policy");
      const target=this.database.prepare("SELECT 1 AS found FROM fep_recovery_policies WHERE participant_id=? AND policy_version=?")
        .get(participantId,toVersion) as {found:number}|undefined;
      if (!target) throw new Error("target recovery policy does not exist");
      this.database.prepare("UPDATE fep_recovery_policy_heads SET active_policy_version=?,activated_at=? WHERE participant_id=?")
        .run(toVersion,appliedAt,participantId);
      this.database.prepare("INSERT INTO fep_recovery_policy_transitions (transition_sha256,participant_id,from_version,to_version,effective_at,applied_at) VALUES (?, ?, ?, ?, ?, ?)")
        .run(transitionSha256,participantId,fromVersion,toVersion,effectiveAt,appliedAt);
      this.appendPolicyTransparencyEntry(participantId,"policy_transition",transitionSha256,appliedAt);
      this.database.exec("COMMIT");
      return {applied:true,transitionSha256};
    } catch(error) { this.database.exec("ROLLBACK"); throw error; }
  }

  getRecoveryPolicy(participantId: string, policyVersion: string): { threshold: number; authorities: Array<{authority_id:string;public_key_pem:string}>; createdAt: string } | null {
    this.assertParticipantId(participantId);
    const policy = this.database.prepare("SELECT threshold,created_at FROM fep_recovery_policies WHERE participant_id=? AND policy_version=?")
      .get(participantId,policyVersion) as {threshold:number;created_at:string} | undefined;
    if (!policy) return null;
    const authorities = this.database.prepare("SELECT authority_id,public_key_pem FROM fep_recovery_policy_authorities WHERE participant_id=? AND policy_version=? ORDER BY authority_id")
      .all(participantId,policyVersion) as Array<{authority_id:string;public_key_pem:string}>;
    return {threshold:Number(policy.threshold),authorities,createdAt:String(policy.created_at)};
  }

  listRecoveryAuthorities(participantId: string): Array<{authorityId:string;status:"active"|"revoked";createdAt:string;revokedAt:string|null}> {
    this.assertParticipantId(participantId);
    const rows=this.database.prepare("SELECT authority_id,status,created_at,revoked_at FROM fep_recovery_authorities WHERE participant_id=? ORDER BY authority_id")
      .all(participantId) as Array<Record<string,unknown>>;
    return rows.map(row=>({authorityId:String(row.authority_id),status:row.status as "active"|"revoked",createdAt:String(row.created_at),revokedAt:row.revoked_at==null?null:String(row.revoked_at)}));
  }

  applyRecoveredParticipantKey(
    recoveryId: string, participantId: string, oldKeyId: string, newKeyId: string,
    newPublicKeyPem: string, statementSha256: string, effectiveAt: string, reason: string
  ): { applied: boolean; recoveryId: string } {
    this.assertParticipantId(participantId);
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(recoveryId) || !/^[A-Za-z0-9._:-]{1,128}$/.test(newKeyId) || oldKeyId === newKeyId) {
      throw new TypeError("recovery and key IDs are invalid");
    }
    if (!/^[a-f0-9]{64}$/.test(statementSha256)) throw new TypeError("statementSha256 must be a SHA-256 hex digest");
    if (!Number.isFinite(Date.parse(effectiveAt)) || typeof reason !== "string" || !reason.trim() || reason.length > 500) {
      throw new TypeError("effectiveAt or reason is invalid");
    }
    const key = createPublicKey(newPublicKeyPem);
    if (key.asymmetricKeyType !== "ed25519") throw new TypeError("only Ed25519 public keys are supported");
    this.database.exec("BEGIN IMMEDIATE");
    try {
      const prior = this.database.prepare("SELECT statement_sha256 FROM fep_key_recoveries WHERE recovery_id = ?").get(recoveryId) as {statement_sha256:string} | undefined;
      if (prior) {
        if (prior.statement_sha256 !== statementSha256) throw new Error("recovery ID already used for a different statement");
        this.database.exec("COMMIT");
        return {applied:false,recoveryId};
      }
      const old = this.database.prepare("SELECT status FROM fep_participant_keys WHERE participant_id = ? AND key_id = ?")
        .get(participantId,oldKeyId) as {status:string} | undefined;
      if (!old) throw new Error("old participant key must exist before recovery");
      this.database.prepare("INSERT INTO fep_participant_keys (participant_id,key_id,algorithm,public_key_pem,status,created_at,revoked_at) VALUES (?, ?, 'Ed25519', ?, 'active', ?, NULL)")
        .run(participantId,newKeyId,newPublicKeyPem,effectiveAt);
      if (old.status === "active") {
        this.database.prepare("UPDATE fep_participant_keys SET status='revoked',revoked_at=? WHERE participant_id=? AND key_id=?")
          .run(effectiveAt,participantId,oldKeyId);
      }
      const event=this.database.prepare("INSERT INTO fep_participant_key_events (participant_id,key_id,action,occurred_at,reason) VALUES (?, ?, ?, ?, ?)");
      event.run(participantId,oldKeyId,"revoked",effectiveAt,"recovery:"+reason);
      event.run(participantId,newKeyId,"registered",effectiveAt,"recovery:"+reason);
      this.database.prepare("INSERT INTO fep_key_recoveries (recovery_id,participant_id,old_key_id,new_key_id,statement_sha256,applied_at) VALUES (?, ?, ?, ?, ?, ?)")
        .run(recoveryId,participantId,oldKeyId,newKeyId,statementSha256,new Date().toISOString());
      this.database.exec("COMMIT");
      return {applied:true,recoveryId};
    } catch (error) {
      this.database.exec("ROLLBACK");
      throw error;
    }
  }

  listParticipantKeyEvents(participantId: string, limit = 100): Array<{
    id: number; participantId: string; keyId: string;
    action: "registered" | "revoked" | "rotation_out" | "rotation_in";
    occurredAt: string; reason: string | null;
  }> {
    this.assertParticipantId(participantId);
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new RangeError("key event limit must be between 1 and 1000");
    const rows = this.database.prepare("SELECT id, participant_id, key_id, action, occurred_at, reason FROM fep_participant_key_events WHERE participant_id = ? ORDER BY id DESC LIMIT ?")
      .all(participantId, limit) as Array<Record<string, unknown>>;
    return rows.map(row => ({ id: Number(row.id), participantId: String(row.participant_id), keyId: String(row.key_id),
      action: row.action as "registered" | "revoked" | "rotation_out" | "rotation_in",
      occurredAt: String(row.occurred_at), reason: row.reason == null ? null : String(row.reason) }));
  }

  verifyParticipantSignatureAt(
    participantId: string, keyId: string, payload: string, signatureBase64Url: string, signedAt: string
  ): { valid: boolean; reason: "valid" | "key_not_found" | "key_not_valid_at_signing_time" | "invalid_signature" } {
    this.assertParticipantId(participantId);
    if (!Number.isFinite(Date.parse(signedAt))) throw new TypeError("signedAt must be a valid timestamp");
    const row = this.database.prepare("SELECT public_key_pem, created_at, revoked_at FROM fep_participant_keys WHERE participant_id = ? AND key_id = ?")
      .get(participantId, keyId) as { public_key_pem: string; created_at: string; revoked_at: string | null } | undefined;
    if (!row) return { valid: false, reason: "key_not_found" };
    const time = Date.parse(signedAt);
    if (time < Date.parse(row.created_at) || (row.revoked_at !== null && time >= Date.parse(row.revoked_at))) {
      return { valid: false, reason: "key_not_valid_at_signing_time" };
    }
    if (typeof payload !== "string" || typeof signatureBase64Url !== "string" || !/^[A-Za-z0-9_-]+$/.test(signatureBase64Url)) {
      return { valid: false, reason: "invalid_signature" };
    }
    try {
      const valid = verifySignature(null, Buffer.from(payload, "utf8"), createPublicKey(row.public_key_pem), Buffer.from(signatureBase64Url, "base64url"));
      return valid ? { valid: true, reason: "valid" } : { valid: false, reason: "invalid_signature" };
    } catch { return { valid: false, reason: "invalid_signature" }; }
  }

  listParticipantKeys(participantId: string): Array<{ keyId: string; algorithm: "Ed25519"; status: "active" | "revoked"; createdAt: string; revokedAt: string | null }> {
    this.assertParticipantId(participantId);
    const rows = this.database.prepare("SELECT key_id, algorithm, status, created_at, revoked_at FROM fep_participant_keys WHERE participant_id = ? ORDER BY key_id")
      .all(participantId) as Array<Record<string, unknown>>;
    return rows.map(row => ({ keyId: String(row.key_id), algorithm: row.algorithm as "Ed25519",
      status: row.status as "active" | "revoked", createdAt: String(row.created_at), revokedAt: row.revoked_at == null ? null : String(row.revoked_at) }));
  }

  verifyParticipantSignature(participantId: string, keyId: string, payload: string, signatureBase64Url: string): { valid: boolean; reason: "valid" | "key_not_found" | "key_revoked" | "invalid_signature" } {
    this.assertParticipantId(participantId);
    const row = this.database.prepare("SELECT public_key_pem, status FROM fep_participant_keys WHERE participant_id = ? AND key_id = ?")
      .get(participantId, keyId) as { public_key_pem: string; status: string } | undefined;
    if (!row) return { valid: false, reason: "key_not_found" };
    if (row.status !== "active") return { valid: false, reason: "key_revoked" };
    if (typeof payload !== "string" || typeof signatureBase64Url !== "string" || !/^[A-Za-z0-9_-]+$/.test(signatureBase64Url)) return { valid: false, reason: "invalid_signature" };
    try {
      const signature = Buffer.from(signatureBase64Url, "base64url");
      const valid = verifySignature(null, Buffer.from(payload, "utf8"), createPublicKey(row.public_key_pem), signature);
      return valid ? { valid: true, reason: "valid" } : { valid: false, reason: "invalid_signature" };
    } catch { return { valid: false, reason: "invalid_signature" }; }
  }

  saveProvenanceCheck(participantId: string, checkedAt = new Date().toISOString()): {
    id: number; checkedAt: string; report: ReturnType<SqliteSyncStore["verifyProjectionProvenance"]>;
  } {
    const report = this.verifyProjectionProvenance(participantId);
    const result = this.database.prepare("INSERT INTO fep_provenance_checks (participant_id, checked_at, report_json) VALUES (?, ?, ?)")
      .run(participantId, checkedAt, JSON.stringify(report));
    return { id: Number(result.lastInsertRowid), checkedAt, report };
  }

  listProvenanceChecks(participantId: string, limit = 50): Array<{
    id: number; checkedAt: string; report: ReturnType<SqliteSyncStore["verifyProjectionProvenance"]>;
  }> {
    this.assertParticipantId(participantId);
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) throw new RangeError("provenance check limit must be between 1 and 500");
    const rows = this.database.prepare("SELECT id, checked_at, report_json FROM fep_provenance_checks WHERE participant_id = ? ORDER BY id DESC LIMIT ?")
      .all(participantId, limit) as Array<{ id: number; checked_at: string; report_json: string }>;
    return rows.map(row => ({ id: Number(row.id), checkedAt: String(row.checked_at),
      report: JSON.parse(row.report_json) as ReturnType<SqliteSyncStore["verifyProjectionProvenance"]> }));
  }

  saveIntegrityAudit(participantId: string, auditedAt = new Date().toISOString()): {
    id: number; auditedAt: string; report: ReturnType<SqliteSyncStore["auditParticipant"]>;
  } {
    const report = this.auditParticipant(participantId);
    const result = this.database.prepare(
      "INSERT INTO fep_integrity_audits (participant_id, audited_at, report_json) VALUES (?, ?, ?)"
    ).run(participantId, auditedAt, JSON.stringify(report));
    return { id: Number(result.lastInsertRowid), auditedAt, report };
  }

  listIntegrityAudits(participantId: string, limit = 50): Array<{
    id: number; auditedAt: string; report: ReturnType<SqliteSyncStore["auditParticipant"]>;
  }> {
    this.assertParticipantId(participantId);
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
      throw new RangeError("audit limit must be between 1 and 500");
    }
    const rows = this.database.prepare(
      "SELECT id, audited_at, report_json FROM fep_integrity_audits WHERE participant_id = ? ORDER BY id DESC LIMIT ?"
    ).all(participantId, limit) as Array<{ id: number; audited_at: string; report_json: string }>;
    return rows.map(row => ({ id: Number(row.id), auditedAt: String(row.audited_at),
      report: JSON.parse(row.report_json) as ReturnType<SqliteSyncStore["auditParticipant"]> }));
  }

  diffIntegrityAudits(participantId: string): {
    participantId: string;
    baseline: { id: number; auditedAt: string } | null;
    latest: { id: number; auditedAt: string } | null;
    newFindings: string[];
    resolvedFindings: string[];
    persistentFindings: string[];
    status: "insufficient_history" | "unchanged" | "changed";
  } {
    this.assertParticipantId(participantId);
    const rows = this.database.prepare(
      "SELECT id, audited_at, report_json FROM fep_integrity_audits WHERE participant_id = ? ORDER BY id DESC LIMIT 2"
    ).all(participantId) as Array<{ id: number; audited_at: string; report_json: string }>;
    if (rows.length < 2) {
      return { participantId, baseline: null,
        latest: rows.length ? { id: Number(rows[0].id), auditedAt: String(rows[0].audited_at) } : null,
        newFindings: [], resolvedFindings: [], persistentFindings: [], status: "insufficient_history" };
    }
    const latestReport = JSON.parse(rows[0].report_json) as { findings: string[] };
    const baselineReport = JSON.parse(rows[1].report_json) as { findings: string[] };
    const latest = new Set(latestReport.findings);
    const baseline = new Set(baselineReport.findings);
    const newFindings = [...latest].filter(item => !baseline.has(item)).sort();
    const resolvedFindings = [...baseline].filter(item => !latest.has(item)).sort();
    const persistentFindings = [...latest].filter(item => baseline.has(item)).sort();
    return {
      participantId,
      baseline: { id: Number(rows[1].id), auditedAt: String(rows[1].audited_at) },
      latest: { id: Number(rows[0].id), auditedAt: String(rows[0].audited_at) },
      newFindings, resolvedFindings, persistentFindings,
      status: newFindings.length || resolvedFindings.length ? "changed" : "unchanged"
    };
  }

  /** Return a SyncTarget scoped to one participant origin/identity. */
  targetFor(participantId: string): SyncTarget {
    this.assertParticipantId(participantId);
    return {
      upsert: (key, record, change) => this.upsert(participantId, key, record, change),
      remove: (key, reason, change) => this.remove(participantId, key, reason, change)
    };
  }

  upsert(participantId: string, key: string, record: HumanityRecord, change: FepChange, observedAt = new Date().toISOString()): boolean {
    this.assertParticipantId(participantId);
    const revision = record.revision ?? change.revision;
    const existing = this.readVersion(participantId, key);
    if (existing && (existing.last_change_sequence > change.sequence || existing.revision > revision)) return false;

    this.database.prepare(`
      INSERT INTO fep_local_records
        (participant_id, record_key, record_id, record_type, revision, status, visibility,
         updated_at, state, body_json, last_change_sequence, source_operation, observed_at, content_sha256)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, 'upsert', ?, ?)
      ON CONFLICT(participant_id, record_key) DO UPDATE SET
        record_id = excluded.record_id, record_type = excluded.record_type,
        revision = excluded.revision, status = excluded.status,
        visibility = excluded.visibility, updated_at = excluded.updated_at,
        state = 'active', body_json = excluded.body_json,
        last_change_sequence = excluded.last_change_sequence,
        source_operation = excluded.source_operation, observed_at = excluded.observed_at,
        content_sha256 = excluded.content_sha256
    `).run(participantId, key, record.id, record.type, revision, record.status,
      record.visibility, record.updated_at, JSON.stringify(record), change.sequence, observedAt,
      createHash('sha256').update(JSON.stringify(record), 'utf8').digest('hex'));
    return true;
  }

  remove(participantId: string, key: string, reason: "withdrawn" | "removed", change: FepChange, observedAt = new Date().toISOString()): boolean {
    this.assertParticipantId(participantId);
    const existing = this.readVersion(participantId, key);
    if (existing && (existing.last_change_sequence > change.sequence || existing.revision > change.revision)) return false;
    this.database.prepare(`
      INSERT INTO fep_local_records
        (participant_id, record_key, record_id, record_type, revision, status, visibility,
         updated_at, state, body_json, last_change_sequence, source_operation, observed_at, content_sha256)
      VALUES (?, ?, ?, ?, ?, ?, 'public', ?, ?, NULL, ?, ?, ?, NULL)
      ON CONFLICT(participant_id, record_key) DO UPDATE SET
        record_id = excluded.record_id, record_type = excluded.record_type,
        revision = excluded.revision, status = excluded.status,
        visibility = excluded.visibility, updated_at = excluded.updated_at,
        state = excluded.state, body_json = NULL,
        last_change_sequence = excluded.last_change_sequence,
        source_operation = excluded.source_operation, observed_at = excluded.observed_at,
        content_sha256 = NULL
    `).run(participantId, key, change.id, change.type, change.revision, reason,
      change.updated_at, reason, change.sequence, reason, observedAt);
    return true;
  }

  getRecord(participantId: string, key: string): StoredRecord | null {
    this.assertParticipantId(participantId);
    const row = this.database.prepare(`
      SELECT participant_id, record_key, record_id, record_type, revision, status,
             visibility, updated_at, state, body_json, last_change_sequence,
             source_operation, observed_at, content_sha256
      FROM fep_local_records WHERE participant_id = ? AND record_key = ?
    `).get(participantId, key) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      participantId: String(row.participant_id), key: String(row.record_key), id: String(row.record_id),
      type: row.record_type as HumanityRecord["type"], revision: Number(row.revision),
      status: String(row.status), visibility: row.visibility as HumanityRecord["visibility"],
      updatedAt: String(row.updated_at), state: row.state as LocalRecordState,
      record: typeof row.body_json === "string" ? JSON.parse(row.body_json) as HumanityRecord : null,
      lastChangeSequence: Number(row.last_change_sequence),
      sourceOperation: row.source_operation as FepChange['operation'],
      observedAt: String(row.observed_at),
      contentSha256: row.content_sha256 == null ? null : String(row.content_sha256)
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


  getTrustedMerkleHead(participantId: string): {
    participantId: string; treeSize: number; logHeadHash: string; merkleRoot: string;
    checkpointJson: string; trustedAt: string;
  } | null {
    this.assertParticipantId(participantId);
    const row = this.database.prepare(
      "SELECT participant_id, tree_size, log_head_hash, merkle_root, checkpoint_json, trusted_at FROM fep_trusted_merkle_heads WHERE participant_id = ?"
    ).get(participantId) as Record<string, unknown> | undefined;
    return row ? { participantId: String(row.participant_id), treeSize: Number(row.tree_size),
      logHeadHash: String(row.log_head_hash), merkleRoot: String(row.merkle_root),
      checkpointJson: String(row.checkpoint_json), trustedAt: String(row.trusted_at) } : null;
  }

  listMerkleHeadEvents(participantId: string, limit = 100): Array<{
    id: number; eventType: string; observedTreeSize: number; observedLogHeadHash: string;
    observedMerkleRoot: string; previousTreeSize: number | null; previousMerkleRoot: string | null;
    observedAt: string; detail: string | null;
  }> {
    this.assertParticipantId(participantId);
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) throw new RangeError("limit must be between 1 and 1000");
    const rows = this.database.prepare(
      "SELECT id, event_type, observed_tree_size, observed_log_head_hash, observed_merkle_root, previous_tree_size, previous_merkle_root, observed_at, detail FROM fep_merkle_head_events WHERE participant_id = ? ORDER BY id DESC LIMIT ?"
    ).all(participantId, limit) as Array<Record<string, unknown>>;
    return rows.map(row => ({ id: Number(row.id), eventType: String(row.event_type),
      observedTreeSize: Number(row.observed_tree_size), observedLogHeadHash: String(row.observed_log_head_hash),
      observedMerkleRoot: String(row.observed_merkle_root),
      previousTreeSize: row.previous_tree_size == null ? null : Number(row.previous_tree_size),
      previousMerkleRoot: row.previous_merkle_root == null ? null : String(row.previous_merkle_root),
      observedAt: String(row.observed_at), detail: row.detail == null ? null : String(row.detail) }));
  }

  recordMerkleHeadEvent(input: {
    participantId: string; eventType: "rollback" | "fork" | "invalid_consistency";
    treeSize: number; logHeadHash: string; merkleRoot: string;
    previousTreeSize: number | null; previousMerkleRoot: string | null; observedAt: string; detail?: string;
  }): void {
    this.assertParticipantId(input.participantId);
    this.database.prepare(
      "INSERT INTO fep_merkle_head_events (participant_id,event_type,observed_tree_size,observed_log_head_hash,observed_merkle_root,previous_tree_size,previous_merkle_root,observed_at,detail) VALUES (?,?,?,?,?,?,?,?,?)"
    ).run(input.participantId,input.eventType,input.treeSize,input.logHeadHash,input.merkleRoot,
      input.previousTreeSize,input.previousMerkleRoot,input.observedAt,input.detail ?? null);
  }

  acceptTrustedMerkleHead(input: {
    participantId: string; treeSize: number; logHeadHash: string; merkleRoot: string;
    checkpointJson: string; trustedAt: string;
    expectedPrevious: { treeSize: number; logHeadHash: string; merkleRoot: string } | null;
  }): "accepted_genesis" | "accepted_extension" | "duplicate" | "concurrent_update" {
    this.assertParticipantId(input.participantId);
    this.database.exec("BEGIN IMMEDIATE");
    try {
      const current = this.getTrustedMerkleHead(input.participantId);
      if (current && current.treeSize === input.treeSize && current.merkleRoot === input.merkleRoot) {
        this.database.prepare("INSERT INTO fep_merkle_head_events (participant_id,event_type,observed_tree_size,observed_log_head_hash,observed_merkle_root,previous_tree_size,previous_merkle_root,observed_at) VALUES (?,?,?,?,?,?,?,?)")
          .run(input.participantId,"duplicate",input.treeSize,input.logHeadHash,input.merkleRoot,current.treeSize,current.merkleRoot,input.trustedAt);
        this.database.exec("COMMIT");
        return "duplicate";
      }
      const matches = current === null ? input.expectedPrevious === null :
        input.expectedPrevious !== null && current.treeSize === input.expectedPrevious.treeSize &&
        current.merkleRoot === input.expectedPrevious.merkleRoot;
      if (!matches) {
        this.database.prepare("INSERT INTO fep_merkle_head_events (participant_id,event_type,observed_tree_size,observed_log_head_hash,observed_merkle_root,previous_tree_size,previous_merkle_root,observed_at,detail) VALUES (?,?,?,?,?,?,?,?,?)")
          .run(input.participantId,"concurrent_update",input.treeSize,input.logHeadHash,input.merkleRoot,
            current?.treeSize ?? null,current?.merkleRoot ?? null,input.trustedAt,"trusted head changed during verification");
        this.database.exec("COMMIT");
        return "concurrent_update";
      }
      const eventType = current ? "accepted_extension" : "accepted_genesis";
      this.database.prepare(`
        INSERT INTO fep_trusted_merkle_heads (participant_id,tree_size,log_head_hash,merkle_root,checkpoint_json,trusted_at)
        VALUES (?,?,?,?,?,?)
        ON CONFLICT(participant_id) DO UPDATE SET tree_size=excluded.tree_size,
          log_head_hash=excluded.log_head_hash, merkle_root=excluded.merkle_root,
          checkpoint_json=excluded.checkpoint_json, trusted_at=excluded.trusted_at
      `).run(input.participantId,input.treeSize,input.logHeadHash,input.merkleRoot,input.checkpointJson,input.trustedAt);
      this.database.prepare("INSERT INTO fep_merkle_head_events (participant_id,event_type,observed_tree_size,observed_log_head_hash,observed_merkle_root,previous_tree_size,previous_merkle_root,observed_at) VALUES (?,?,?,?,?,?,?,?)")
        .run(input.participantId,eventType,input.treeSize,input.logHeadHash,input.merkleRoot,
          current?.treeSize ?? null,current?.merkleRoot ?? null,input.trustedAt);
      this.database.exec("COMMIT");
      return eventType;
    } catch (error) {
      this.database.exec("ROLLBACK");
      throw error;
    }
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
