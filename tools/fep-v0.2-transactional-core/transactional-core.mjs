import { createHash, randomUUID } from "node:crypto";
import { mkdir, open, readFile, rm } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { applyParticipantEvent } from "../fep-v0.2-participant-registry/registry.mjs";
import { createAuditLog, appendAuditEvent, verifyAuditLog } from "../fep-v0.2-audit-transparency/audit.mjs";

const HEADER = { type: "aster-federation-wal", version: 1, algorithm: "sha-256" };
const GENESIS = "0".repeat(64);

function canonical(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object" &&
      (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return "{" + Object.keys(value).sort().map(k => JSON.stringify(k) + ":" + canonical(value[k])).join(",") + "}";
  }
  throw new Error("wal_value_not_canonical");
}
function hash(value) {
  return createHash("sha256").update(canonical(value), "utf8").digest("hex");
}
function same(a, b) {
  return canonical(a) === canonical(b);
}
function decodeWal(raw) {
  if (!raw.endsWith("\n")) return { outcome: "invalid", reason: "wal_truncated_record" };
  const lines = raw.trimEnd().split("\n");
  let header;
  try { header = JSON.parse(lines[0]); } catch { return { outcome: "invalid", reason: "wal_header_invalid" }; }
  if (!same(header, HEADER)) return { outcome: "invalid", reason: "wal_header_unsupported" };
  let previousHash = GENESIS;
  const records = [];
  for (let i = 1; i < lines.length; i += 1) {
    let record;
    try { record = JSON.parse(lines[i]); } catch { return { outcome: "invalid", reason: "wal_record_json_invalid" }; }
    const body = { sequence: i, transactionId: record?.transactionId,
      previousHash: record?.previousHash, registry: record?.registry,
      auditEvent: record?.auditEvent };
    let expectedHash;
    try { expectedHash = hash(body); } catch { return { outcome: "invalid", reason: "wal_record_not_canonical", failedSequence: i }; }
    if (!record || record.sequence !== i ||
        typeof record.transactionId !== "string" || !record.transactionId ||
        record.previousHash !== previousHash ||
        typeof record.auditEvent?.eventId !== "string" ||
        record.recordHash !== expectedHash) {
      return { outcome: "invalid", reason: "wal_chain_or_record_invalid", failedSequence: i };
    }
    previousHash = record.recordHash;
    records.push(record);
  }
  return { outcome: "valid", records, headHash: previousHash };
}

/**
 * WAL-first coordinator. The WAL is the commit point; registry and audit files
 * are rebuildable projections. All three files must share a single-host,
 * local filesystem and this coordinator's exclusive lock.
 */
export function createTransactionalFederationCore({
  walPath, registryStore, auditStore, faultInjector = () => {}
}) {
  if (typeof walPath !== "string" || !walPath.trim() ||
      !registryStore || typeof registryStore.load !== "function" ||
      typeof registryStore.save !== "function" ||
      !auditStore || typeof auditStore.load !== "function" ||
      typeof auditStore.append !== "function") {
    throw new TypeError("wal_path_and_projection_stores_required");
  }
  const target = resolve(walPath);
  const lockPath = target + ".lock";

  async function readWal() {
    try { return decodeWal(await readFile(target, "utf8")); }
    catch (error) {
      if (error.code === "ENOENT") return { outcome: "valid", records: [], headHash: GENESIS };
      return { outcome: "unavailable", reason: "wal_read_failed" };
    }
  }

  async function appendWal(record) {
    let handle;
    try {
      handle = await open(target, "a+", 0o600);
      const stat = await handle.stat();
      if (stat.size === 0) {
        await handle.writeFile(JSON.stringify(HEADER) + "\n", "utf8");
        await handle.sync();
      }
      await handle.writeFile(JSON.stringify(record) + "\n", "utf8");
      await handle.sync();
      return { outcome: "committed" };
    } catch {
      return { outcome: "unavailable", reason: "wal_append_failed" };
    } finally {
      await handle?.close().catch(() => undefined);
    }
  }

  async function project(record, totalTransactions) {
    const currentRegistry = await registryStore.load();
    if (currentRegistry.outcome !== "valid") return currentRegistry;
    const expectedEvents = record.registry.events;
    const currentEvents = currentRegistry.registry.events;
    if (currentEvents.length < expectedEvents.length) {
      if (!same(expectedEvents.slice(0, currentEvents.length), currentEvents)) {
        return { outcome: "conflict", reason: "registry_projection_diverged" };
      }
      const saved = await registryStore.save(record.registry, currentRegistry.revision);
      if (saved.outcome !== "saved") return saved;
    } else if (!same(currentEvents.slice(0, expectedEvents.length), expectedEvents) ||
        (currentEvents.length === expectedEvents.length &&
         !same(currentRegistry.registry, record.registry))) {
      return { outcome: "conflict", reason: "registry_projection_diverged" };
    }
    await faultInjector("after_registry_projection", record);

    const currentAudit = await auditStore.load();
    if (currentAudit.outcome !== "valid") return currentAudit;
    if (currentAudit.log.entries.length > totalTransactions) {
      return { outcome: "conflict", reason: "audit_projection_ahead_of_wal" };
    }
    const auditEvent = record.auditEvent;
    const eventIndex = record.sequence - 1;
    const existing = currentAudit.log.entries[eventIndex];
    if (existing) {
      if (existing.event.eventId !== auditEvent.eventId ||
          existing.entryHash !== hash({ sequence: existing.sequence,
            previousHash: existing.previousHash, event: existing.event })) {
        return { outcome: "conflict", reason: "audit_projection_diverged" };
      }
    } else {
      if (currentAudit.log.entries.length !== eventIndex) {
        return { outcome: "conflict", reason: "audit_projection_sequence_gap" };
      }
      const appended = await auditStore.append(auditEvent);
      if (appended.outcome !== "appended") return appended;
    }
    return { outcome: "projected" };
  }

  async function withLock(operation) {
    await mkdir(dirname(target), { recursive: true, mode: 0o700 });
    let lock;
    try { lock = await open(lockPath, "wx", 0o600); }
    catch (error) {
      if (error.code === "EEXIST") return { outcome: "conflict", reason: "transactional_core_locked" };
      return { outcome: "unavailable", reason: "transaction_lock_failed" };
    }
    try { return await operation(); }
    finally {
      await lock?.close().catch(() => undefined);
      await rm(lockPath, { force: true }).catch(() => undefined);
    }
  }

  async function recoverUnlocked() {
    const wal = await readWal();
    if (wal.outcome !== "valid") return wal;
    for (const record of wal.records) {
      const projected = await project(record, wal.records.length);
      if (projected.outcome !== "projected") return {
        outcome: "recovery_required", reason: "projection_reconciliation_failed",
        transactionId: record.transactionId, detail: projected
      };
    }
    return { outcome: "recovered", transactionCount: wal.records.length, headHash: wal.headHash };
  }

  return {
    recover() {
      return withLock(recoverUnlocked);
    },

    async applyEvent(participantId, event) {
      return withLock(async () => {
        const recovered = await recoverUnlocked();
        if (recovered.outcome !== "recovered") return recovered;
        const current = await registryStore.load();
        if (current.outcome !== "valid") return current;
        const applied = applyParticipantEvent(current.registry, participantId, event);
        if (applied.outcome !== "accepted") return applied;

        const audit = await auditStore.load();
        if (audit.outcome !== "valid") return audit;
        const auditAppended = appendAuditEvent(audit.log, applied.auditEvent);
        if (auditAppended.outcome !== "accepted") return auditAppended;
        const wal = await readWal();
        if (wal.outcome !== "valid") return wal;
        const body = {
          sequence: wal.records.length + 1,
          transactionId: randomUUID(),
          previousHash: wal.headHash,
          registry: applied.registry,
          auditEvent: applied.auditEvent
        };
        const record = { ...body, recordHash: hash(body) };
        const committed = await appendWal(record);
        if (committed.outcome !== "committed") return committed;
        await faultInjector("after_wal_fsync", record);
        const projected = await project(record, wal.records.length);
        if (projected.outcome !== "projected") return {
          outcome: "committed_pending_recovery", transactionId: record.transactionId,
          detail: projected
        };
        await faultInjector("after_projection", record);
        return { outcome: "committed", transactionId: record.transactionId,
          sequence: record.sequence, headHash: record.recordHash,
          participant: applied.participant, auditEvent: applied.auditEvent };
      });
    },

    async status() {
      const wal = await readWal();
      if (wal.outcome !== "valid") return wal;
      const registry = await registryStore.load();
      const audit = await auditStore.load();
      if (registry.outcome !== "valid" || audit.outcome !== "valid") {
        return { outcome: "unavailable", reason: "projection_unavailable" };
      }
      const auditVerification = verifyAuditLog(audit.log);
      if (auditVerification.outcome !== "valid") return auditVerification;
      return { outcome: "valid", walTransactions: wal.records.length,
        registryEvents: registry.registry.events.length,
        auditEntries: audit.log.entries.length, walHeadHash: wal.headHash,
        auditHeadHash: audit.log.headHash };
    }
  };
}
