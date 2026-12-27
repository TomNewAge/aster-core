import { open, readFile, mkdir, rm } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import {
  createAuditLog, appendAuditEvent, verifyAuditLog, createTransparencyCheckpoint
} from "./audit.mjs";

const HEADER = Object.freeze({ type: "aster-audit-log", version: 1, algorithm: "sha-256" });

function invalid(reason) {
  return { outcome: "invalid", reason };
}
function parseLines(raw) {
  if (!raw.endsWith("\n")) return invalid("audit_log_truncated_line");
  const lines = raw.trimEnd().split("\n");
  if (lines.length === 0) return invalid("audit_log_empty");
  let header;
  try { header = JSON.parse(lines[0]); } catch {
    return invalid("audit_log_header_invalid");
  }
  if (JSON.stringify(header) !== JSON.stringify(HEADER)) {
    return invalid("audit_log_header_unsupported");
  }
  let log = createAuditLog();
  for (let index = 1; index < lines.length; index += 1) {
    let record;
    try { record = JSON.parse(lines[index]); } catch {
      return invalid("audit_log_record_json_invalid");
    }
    const appended = appendAuditEvent(log, record?.event);
    if (appended.outcome !== "accepted" ||
        JSON.stringify(appended.entry) !== JSON.stringify(record)) {
      return invalid("audit_log_record_chain_invalid");
    }
    log = appended.log;
  }
  const verified = verifyAuditLog(log);
  return verified.outcome === "valid"
    ? { outcome: "valid", log, entryCount: verified.entryCount, headHash: verified.headHash }
    : invalid("audit_log_chain_invalid");
}

/**
 * Append-only JSONL audit store for one host. Each record is fsynced before
 * success is returned. An exclusive lock serializes local writers.
 * A partial trailing record or invalid chain fails closed.
 */
export function createFileAuditStore({ filePath }) {
  if (typeof filePath !== "string" || !filePath.trim()) {
    throw new TypeError("absolute_audit_file_path_required");
  }
  const target = resolve(filePath);
  const lockPath = target + ".lock";

  async function loadUnlocked() {
    try {
      return parseLines(await readFile(target, "utf8"));
    } catch (error) {
      if (error.code === "ENOENT") {
        return { outcome: "valid", log: createAuditLog(), entryCount: 0,
          headHash: "0".repeat(64) };
      }
      return { outcome: "unavailable", reason: "audit_log_read_failed" };
    }
  }

  return {
    async load() {
      return loadUnlocked();
    },

    async append(event) {
      await mkdir(dirname(target), { recursive: true, mode: 0o700 });
      let lock;
      try {
        lock = await open(lockPath, "wx", 0o600);
      } catch (error) {
        if (error.code === "EEXIST") return { outcome: "conflict", reason: "audit_store_locked" };
        return { outcome: "unavailable", reason: "audit_store_lock_failed" };
      }

      try {
        let current = await loadUnlocked();
        if (current.outcome !== "valid") return current;
        let handle;
        try {
          handle = await open(target, "a+", 0o600);
          const stat = await handle.stat();
          if (stat.size === 0) {
            await handle.writeFile(JSON.stringify(HEADER) + "\n", "utf8");
            await handle.sync();
            current = { ...current, log: createAuditLog() };
          }
          const appended = appendAuditEvent(current.log, event);
          if (appended.outcome !== "accepted") return appended;
          await handle.writeFile(JSON.stringify(appended.entry) + "\n", "utf8");
          await handle.sync();
          return { outcome: "appended", entry: appended.entry,
            entryCount: appended.log.entries.length, headHash: appended.log.headHash };
        } finally {
          await handle?.close().catch(() => undefined);
        }
      } catch {
        return { outcome: "unavailable", reason: "audit_store_append_failed" };
      } finally {
        await lock?.close().catch(() => undefined);
        await rm(lockPath, { force: true }).catch(() => undefined);
      }
    },

    async checkpoint(createdAt) {
      const current = await loadUnlocked();
      if (current.outcome !== "valid") return current;
      return createTransparencyCheckpoint(current.log, createdAt);
    }
  };
}
