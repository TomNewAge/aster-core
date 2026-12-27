import { createHash } from "node:crypto";
import { mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname, basename, resolve } from "node:path";
import { createParticipantRegistry } from "./registry.mjs";

function canonicalize(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non_finite_number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
  if (value && typeof value === "object") {
    if (Object.getPrototypeOf(value) !== Object.prototype &&
        Object.getPrototypeOf(value) !== null) throw new Error("unsupported_object_type");
    return "{" + Object.keys(value).sort()
      .map(key => JSON.stringify(key) + ":" + canonicalize(value[key])).join(",") + "}";
  }
  throw new Error("unsupported_value_type");
}
function checksum(revision, registry) {
  return createHash("sha256")
    .update(canonicalize({ version: 1, revision, registry }), "utf8")
    .digest("hex");
}
function validRegistry(registry) {
  return registry && typeof registry === "object" &&
    Array.isArray(registry.participants) && Array.isArray(registry.events);
}
function decode(raw) {
  let envelope;
  try { envelope = JSON.parse(raw); } catch {
    return { outcome: "invalid", reason: "store_json_invalid" };
  }
  if (!envelope || envelope.version !== 1 ||
      !Number.isSafeInteger(envelope.revision) || envelope.revision < 1 ||
      !validRegistry(envelope.registry) ||
      !/^[a-f0-9]{64}$/.test(envelope.checksum ?? "")) {
    return { outcome: "invalid", reason: "store_envelope_invalid" };
  }
  if (checksum(envelope.revision, envelope.registry) !== envelope.checksum) {
    return { outcome: "invalid", reason: "store_checksum_mismatch" };
  }
  return { outcome: "valid", revision: envelope.revision, registry: envelope.registry };
}

/**
 * Local durable snapshot adapter with atomic replacement and an exclusive
 * lock-file guard. This is a single-host reference adapter, not distributed
 * consensus, multi-host locking, or protection against a privileged rewrite.
 */
export function createFileParticipantRegistryStore({ filePath }) {
  if (typeof filePath !== "string" || !filePath.trim()) {
    throw new TypeError("absolute_store_file_path_required");
  }
  const target = resolve(filePath);
  const lockPath = target + ".lock";

  async function readCurrent() {
    try {
      return decode(await readFile(target, "utf8"));
    } catch (error) {
      if (error.code === "ENOENT") {
        return { outcome: "valid", revision: 0, registry: createParticipantRegistry() };
      }
      return { outcome: "unavailable", reason: "store_read_failed" };
    }
  }

  return {
    async load() {
      return readCurrent();
    },

    async save(registry, expectedRevision) {
      if (!validRegistry(registry) || !Number.isSafeInteger(expectedRevision) ||
          expectedRevision < 0) {
        return { outcome: "invalid", reason: "invalid_registry_or_revision" };
      }
      await mkdir(dirname(target), { recursive: true, mode: 0o700 });
      let lock;
      let temporaryPath;
      try {
        lock = await open(lockPath, "wx", 0o600);
      } catch (error) {
        if (error.code === "EEXIST") return { outcome: "conflict", reason: "store_locked" };
        return { outcome: "unavailable", reason: "store_lock_failed" };
      }

      try {
        const current = await readCurrent();
        if (current.outcome !== "valid") return current;
        if (current.revision !== expectedRevision) {
          return { outcome: "conflict", reason: "revision_mismatch",
            currentRevision: current.revision };
        }
        const revision = current.revision + 1;
        const envelope = {
          version: 1, revision, registry,
          checksum: checksum(revision, registry)
        };
        temporaryPath = resolve(dirname(target),
          "." + basename(target) + "." + process.pid + "." + revision + ".tmp");
        const handle = await open(temporaryPath, "wx", 0o600);
        try {
          await handle.writeFile(JSON.stringify(envelope) + "\n", "utf8");
          await handle.sync();
        } finally {
          await handle.close();
        }
        await rename(temporaryPath, target);
        temporaryPath = undefined;
        const directory = await open(dirname(target), "r");
        try { await directory.sync(); } finally { await directory.close(); }
        return { outcome: "saved", revision };
      } catch {
        return { outcome: "unavailable", reason: "store_write_failed" };
      } finally {
        if (temporaryPath) await rm(temporaryPath, { force: true }).catch(() => undefined);
        await lock?.close().catch(() => undefined);
        await rm(lockPath, { force: true }).catch(() => undefined);
      }
    }
  };
}
