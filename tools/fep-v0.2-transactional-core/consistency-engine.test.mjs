import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { registerParticipant } from "../fep-v0.2-participant-registry/registry.mjs";
import { createFileParticipantRegistryStore } from "../fep-v0.2-participant-registry/file-store.mjs";
import { createFileAuditStore } from "../fep-v0.2-audit-transparency/audit-store.mjs";
import { createTransactionalFederationCore } from "./transactional-core.mjs";
import { inspectFederationConsistency, repairFederationConsistency } from "./consistency-engine.mjs";

const metadata = {
  participantId: "participant-a", origin: "https://node-a.example",
  jwksUri: "https://node-a.example/.well-known/jwks.json",
  keyFingerprint: "A".repeat(43), registeredAt: "2026-12-27T00:00:00.000Z"
};
const event = {
  eventId: "consistency-event-1", type: "participant_activated", toState: "ACTIVE",
  occurredAt: "2026-12-27T03:30:00.000Z", actorId: "steward-1",
  reasonCode: "approved_onboarding",
  authorization: { authenticated: true, approved: true,
    approvalId: "approval-1", actorId: "steward-1" }
};

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), "aster-consistency-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const walPath = join(directory, "transactions.jsonl");
  const registryPath = join(directory, "registry.json");
  const auditPath = join(directory, "audit.jsonl");
  const registryStore = createFileParticipantRegistryStore({ filePath: registryPath });
  const auditStore = createFileAuditStore({ filePath: auditPath });
  const loaded = await registryStore.load();
  const registered = registerParticipant(loaded.registry, metadata);
  assert.equal(registered.outcome, "accepted");
  assert.equal((await registryStore.save(registered.registry, loaded.revision)).outcome, "saved");
  const core = createTransactionalFederationCore({ walPath, registryStore, auditStore });
  assert.equal((await core.applyEvent("participant-a", event)).outcome, "committed");
  return { directory, walPath, registryPath, auditPath, registryStore, auditStore, core };
}

test("reports a fully consistent WAL, registry and audit history", async t => {
  const f = await fixture(t);
  const report = await inspectFederationConsistency(f);
  assert.equal(report.outcome, "consistent");
  assert.equal(report.healthy, true);
  assert.equal(report.walTransactions, 1);
  assert.equal(report.registryEvents, 1);
  assert.equal(report.auditEntries, 1);
  assert.deepEqual(report.issues, []);
});

test("detects a valid-but-divergent registry projection without overwriting it", async t => {
  const f = await fixture(t);
  const current = await f.registryStore.load();
  const changed = {
    ...current.registry,
    participants: current.registry.participants.map(p => ({ ...p, state: "SUSPENDED" }))
  };
  assert.equal((await f.registryStore.save(changed, current.revision)).outcome, "saved");
  const report = await inspectFederationConsistency(f);
  assert.equal(report.outcome, "inconsistent");
  assert.ok(report.issues.some(x => x.code === "registry_differs_from_wal_head"));
  const repair = await repairFederationConsistency({ ...f, core: f.core });
  assert.equal(repair.outcome, "recovery_failed");
  assert.equal((await f.registryStore.load()).registry.participants[0].state, "SUSPENDED");
});

test("detects an audit projection that contains an event absent from WAL", async t => {
  const f = await fixture(t);
  const extra = await f.auditStore.append({
    eventId: "uncommitted-event", participantId: "participant-a",
    type: "participant_suspended", fromState: "ACTIVE", toState: "SUSPENDED",
    occurredAt: "2026-12-27T03:31:00.000Z", actorId: "steward-1",
    approvalId: "approval-2", reasonCode: "test_divergence"
  });
  assert.equal(extra.outcome, "appended");
  const report = await inspectFederationConsistency(f);
  assert.equal(report.outcome, "inconsistent");
  assert.ok(report.issues.some(x => x.code === "audit_wal_transaction_count_mismatch"));
  const repair = await repairFederationConsistency({ ...f, core: f.core });
  assert.equal(repair.outcome, "recovery_failed");
});

test("restores a missing registry and audit projection from the WAL", async t => {
  const f = await fixture(t);
  await unlink(f.registryPath);
  await unlink(f.auditPath);
  const before = await inspectFederationConsistency(f);
  assert.equal(before.outcome, "inconsistent");
  const repaired = await repairFederationConsistency({ ...f, core: f.core });
  assert.equal(repaired.outcome, "repaired_and_consistent");
  assert.equal(repaired.report.registryEvents, 1);
  assert.equal(repaired.report.auditEntries, 1);
});

test("fails closed when the WAL is corrupted", async t => {
  const f = await fixture(t);
  await writeFile(f.walPath, '{"type":"aster-federation-wal","version":1,"algorithm":"sha-256"}\n{"bad":true}\n');
  const report = await inspectFederationConsistency(f);
  assert.equal(report.outcome, "inconsistent");
  assert.ok(report.issues.some(x => x.code === "wal_unavailable_or_invalid"));
  const repaired = await repairFederationConsistency({ ...f, core: f.core });
  assert.equal(repaired.outcome, "recovery_failed");
});

test("detects audit content divergence even when the audit chain itself is valid", async t => {
  const f = await fixture(t);
  const original = await f.auditStore.load();
  // Rebuild a valid audit projection with a different normalized event.
  const { createAuditLog, appendAuditEvent } = await import("../fep-v0.2-audit-transparency/audit.mjs");
  const rebuilt = appendAuditEvent(createAuditLog(), {
    ...original.log.entries[0].event, eventId: "different-event-id"
  });
  assert.equal(rebuilt.outcome, "accepted");
  const { createHash } = await import("node:crypto");
  const { open } = await import("node:fs/promises");
  const file = await open(f.auditPath, "w", 0o600);
  try {
    await file.writeFile(JSON.stringify({ type: "aster-audit-log", version: 1, algorithm: "sha-256" }) + "\n");
    await file.writeFile(JSON.stringify(rebuilt.entry) + "\n");
    await file.sync();
  } finally { await file.close(); }
  const report = await inspectFederationConsistency(f);
  assert.equal(report.outcome, "inconsistent");
  assert.ok(report.issues.some(x => x.code === "audit_event_differs_from_wal"));
});
