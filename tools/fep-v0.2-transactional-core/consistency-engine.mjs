import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { verifyAuditLog } from "../fep-v0.2-audit-transparency/audit.mjs";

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
  throw new Error("consistency_value_not_canonical");
}
function same(a, b) {
  try { return canonical(a) === canonical(b); } catch { return false; }
}
function digest(value) {
  return createHash("sha256").update(canonical(value), "utf8").digest("hex");
}
async function readWal(path) {
  try {
    const raw = await readFile(resolve(path), "utf8");
    if (!raw.endsWith("\n")) return { outcome: "invalid", reason: "wal_truncated_record" };
    const lines = raw.trimEnd().split("\n");
    let header;
    try { header = JSON.parse(lines[0]); } catch { return { outcome: "invalid", reason: "wal_header_invalid" }; }
    if (!same(header, HEADER)) return { outcome: "invalid", reason: "wal_header_unsupported" };
    let previousHash = GENESIS;
    const records = [];
    for (let i = 1; i < lines.length; i += 1) {
      let record;
      try { record = JSON.parse(lines[i]); } catch { return { outcome: "invalid", reason: "wal_record_json_invalid", failedSequence: i }; }
      const body = { sequence: i, transactionId: record?.transactionId,
        previousHash: record?.previousHash, registry: record?.registry, auditEvent: record?.auditEvent };
      let expected;
      try { expected = digest(body); } catch { return { outcome: "invalid", reason: "wal_record_not_canonical", failedSequence: i }; }
      if (!record || record.sequence !== i || typeof record.transactionId !== "string" ||
          !record.transactionId || record.previousHash !== previousHash ||
          !record.registry || !Array.isArray(record.registry.events) ||
          !Array.isArray(record.registry.participants) ||
          record.auditEvent?.eventId !== record.registry.events.at(-1)?.eventId ||
          record.recordHash !== expected) {
        return { outcome: "invalid", reason: "wal_chain_or_record_invalid", failedSequence: i };
      }
      previousHash = record.recordHash;
      records.push(record);
    }
    return { outcome: "valid", records, headHash: previousHash };
  } catch (error) {
    if (error.code === "ENOENT") return { outcome: "valid", records: [], headHash: GENESIS };
    return { outcome: "unavailable", reason: "wal_read_failed" };
  }
}

function issue(code, severity, details = {}) {
  return { code, severity, ...details };
}

/**
 * Read-only cross-check of WAL, registry and audit projections. No repair is
 * attempted here. Use repairFederationConsistency for WAL-led reconciliation.
 */
export async function inspectFederationConsistency({ walPath, registryStore, auditStore }) {
  if (typeof walPath !== "string" || !registryStore || !auditStore) {
    throw new TypeError("wal_path_and_projection_stores_required");
  }
  const [wal, registry, audit] = await Promise.all([
    readWal(walPath), registryStore.load(), auditStore.load()
  ]);
  const issues = [];
  if (wal.outcome !== "valid") issues.push(issue("wal_unavailable_or_invalid", "critical", { detail: wal }));
  if (registry.outcome !== "valid") issues.push(issue("registry_unavailable_or_invalid", "critical", { detail: registry }));
  if (audit.outcome !== "valid") issues.push(issue("audit_unavailable_or_invalid", "critical", { detail: audit }));
  if (issues.length) return {
    outcome: "inconsistent", healthy: false, walTransactions: wal.records?.length ?? null,
    registryEvents: registry.registry?.events?.length ?? null,
    auditEntries: audit.log?.entries?.length ?? null, issues
  };

  const records = wal.records;
  const last = records.at(-1);
  const expectedRegistry = last?.registry;
  const expectedEvents = expectedRegistry?.events ?? [];
  const registryEvents = registry.registry.events;
  if (expectedRegistry) {
    if (!same(registry.registry, expectedRegistry)) {
      issues.push(issue("registry_differs_from_wal_head", "critical", {
        walEventCount: expectedEvents.length, registryEventCount: registryEvents.length
      }));
    }
  } else if (registryEvents.length !== 0) {
    issues.push(issue("registry_has_events_without_wal_transactions", "critical"));
  }

  if (registryEvents.length !== records.length) {
    issues.push(issue("registry_wal_transaction_count_mismatch", "critical", {
      walTransactions: records.length, registryEvents: registryEvents.length
    }));
  }
  for (let i = 0; i < records.length; i += 1) {
    const record = records[i];
    if (!same(record.registry.events, records[i - 1]?.registry.events
      ? record.registry.events.slice(0, -1) : record.registry.events.slice(0, 0))) {
      // The full snapshots must extend the preceding committed event history.
      const prior = records[i - 1]?.registry.events ?? [];
      if (!same(record.registry.events.slice(0, prior.length), prior)) {
        issues.push(issue("wal_registry_history_not_monotonic", "critical", { sequence: i + 1 }));
        break;
      }
    }
    const lastEvent = record.registry.events.at(-1);
    if (!same(lastEvent, record.auditEvent) ||
        record.auditEvent.sequence !== i + 1) {
      issues.push(issue("wal_record_event_mismatch", "critical", { sequence: i + 1 }));
      break;
    }
  }

  const auditVerification = verifyAuditLog(audit.log);
  if (auditVerification.outcome !== "valid") {
    issues.push(issue("audit_chain_invalid", "critical", { detail: auditVerification }));
  }
  const auditEntries = audit.log.entries;
  if (auditEntries.length !== records.length) {
    issues.push(issue("audit_wal_transaction_count_mismatch", "critical", {
      walTransactions: records.length, auditEntries: auditEntries.length
    }));
  }
  for (let i = 0; i < Math.min(auditEntries.length, records.length); i += 1) {
    if (!same(auditEntries[i].event, records[i].auditEvent)) {
      issues.push(issue("audit_event_differs_from_wal", "critical", { sequence: i + 1 }));
      break;
    }
  }

  return {
    outcome: issues.length ? "inconsistent" : "consistent",
    healthy: issues.length === 0,
    walTransactions: records.length,
    registryEvents: registryEvents.length,
    auditEntries: auditEntries.length,
    walHeadHash: wal.headHash,
    auditHeadHash: audit.log.headHash,
    registryRevision: registry.revision,
    issues
  };
}

/**
 * Rebuild missing/behind projections from the authoritative WAL, then perform
 * a read-only consistency inspection. Divergent or corrupt projections fail
 * closed and are never overwritten automatically.
 */
export async function repairFederationConsistency({ walPath, registryStore, auditStore, core }) {
  if (!core || typeof core.recover !== "function") {
    throw new TypeError("transactional_core_recovery_api_required");
  }
  const recovery = await core.recover();
  if (recovery.outcome !== "recovered") {
    return { outcome: "recovery_failed", recovery };
  }
  const report = await inspectFederationConsistency({ walPath, registryStore, auditStore });
  return {
    outcome: report.healthy ? "repaired_and_consistent" : "inconsistent",
    recovery, report
  };
}
