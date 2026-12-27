import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createParticipantRegistry, registerParticipant, getParticipant } from "../fep-v0.2-participant-registry/registry.mjs";
import { createFileParticipantRegistryStore } from "../fep-v0.2-participant-registry/file-store.mjs";
import { createFileAuditStore } from "../fep-v0.2-audit-transparency/audit-store.mjs";
import { createTransactionalFederationCore } from "./transactional-core.mjs";

const metadata = {
  participantId: "participant-a", origin: "https://node-a.example",
  jwksUri: "https://node-a.example/.well-known/jwks.json",
  keyFingerprint: "A".repeat(43), registeredAt: "2026-12-27T00:00:00.000Z"
};
const authorization = {
  authenticated: true, approved: true, approvalId: "approval-1", actorId: "steward-1"
};
const activation = {
  eventId: "event-activate-1", type: "participant_activated", toState: "ACTIVE",
  occurredAt: "2026-12-27T03:00:00.000Z", actorId: "steward-1",
  reasonCode: "approved_onboarding", authorization
};

async function fixture(t, options = {}) {
  const directory = await mkdtemp(join(tmpdir(), "aster-transaction-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const registryStore = createFileParticipantRegistryStore({
    filePath: join(directory, "registry.json")
  });
  const auditStore = createFileAuditStore({ filePath: join(directory, "audit.jsonl") });
  const initial = await registryStore.load();
  const registered = registerParticipant(initial.registry, metadata);
  assert.equal(registered.outcome, "accepted");
  assert.equal((await registryStore.save(registered.registry, initial.revision)).outcome, "saved");
  const core = createTransactionalFederationCore({
    walPath: join(directory, "transactions.jsonl"), registryStore, auditStore,
    ...options
  });
  return { core, registryStore, auditStore, directory };
}

test("commits registry and audit projections from one WAL transaction", async t => {
  const { core, registryStore, auditStore } = await fixture(t);
  const result = await core.applyEvent("participant-a", activation);
  assert.equal(result.outcome, "committed");
  const registry = await registryStore.load();
  const audit = await auditStore.load();
  assert.equal(getParticipant(registry.registry, "participant-a").state, "ACTIVE");
  assert.equal(registry.registry.events.length, 1);
  assert.equal(audit.log.entries.length, 1);
  assert.equal(audit.log.entries[0].event.eventId, activation.eventId);
  assert.deepEqual(await core.status(), {
    outcome: "valid", walTransactions: 1, registryEvents: 1, auditEntries: 1,
    walHeadHash: result.headHash, auditHeadHash: audit.log.headHash
  });
});

test("recovers a crash immediately after the WAL commit point", async t => {
  let crash = true;
  const { core, registryStore, auditStore, directory } = await fixture(t, {
    faultInjector(stage) {
      if (stage === "after_wal_fsync" && crash) {
        crash = false;
        throw new Error("simulated_process_crash");
      }
    }
  });
  await assert.rejects(core.applyEvent("participant-a", activation), /simulated_process_crash/);
  assert.equal((await registryStore.load()).registry.events.length, 0);
  assert.equal((await auditStore.load()).entryCount, 0);

  const restarted = createTransactionalFederationCore({
    walPath: join(directory, "transactions.jsonl"), registryStore, auditStore
  });
  const recovered = await restarted.recover();
  assert.equal(recovered.outcome, "recovered");
  assert.equal(recovered.transactionCount, 1);
  assert.equal(getParticipant((await registryStore.load()).registry, "participant-a").state, "ACTIVE");
  assert.equal((await auditStore.load()).entryCount, 1);
});

test("recovers a crash between registry and audit projection writes", async t => {
  let crash = true;
  const { core, registryStore, auditStore, directory } = await fixture(t, {
    faultInjector(stage) {
      if (stage === "after_registry_projection" && crash) {
        crash = false;
        throw new Error("simulated_projection_crash");
      }
    }
  });
  await assert.rejects(core.applyEvent("participant-a", activation), /simulated_projection_crash/);
  assert.equal((await registryStore.load()).registry.events.length, 1);
  assert.equal((await auditStore.load()).entryCount, 0);

  const restarted = createTransactionalFederationCore({
    walPath: join(directory, "transactions.jsonl"), registryStore, auditStore
  });
  assert.equal((await restarted.recover()).outcome, "recovered");
  assert.equal((await registryStore.load()).registry.events.length, 1);
  assert.equal((await auditStore.load()).entryCount, 1);
});

test("rejects duplicate event replay without creating another transaction", async t => {
  const { core } = await fixture(t);
  assert.equal((await core.applyEvent("participant-a", activation)).outcome, "committed");
  const duplicate = await core.applyEvent("participant-a", activation);
  assert.equal(duplicate.outcome, "rejected");
  assert.equal(duplicate.reason, "duplicate_event_id");
  assert.equal((await core.status()).walTransactions, 1);
});

test("fails closed on a truncated WAL record", async t => {
  const { core, directory } = await fixture(t);
  assert.equal((await core.applyEvent("participant-a", activation)).outcome, "committed");
  const { writeFile } = await import("node:fs/promises");
  await writeFile(join(directory, "transactions.jsonl"), '{"type":"aster-federation-wal"}\n{"partial":');
  const restarted = createTransactionalFederationCore({
    walPath: join(directory, "transactions.jsonl"),
    registryStore: (await fixtureStores(directory)).registryStore,
    auditStore: (await fixtureStores(directory)).auditStore
  });
  assert.equal((await restarted.recover()).reason, "wal_truncated_record");
});

async function fixtureStores(directory) {
  return {
    registryStore: createFileParticipantRegistryStore({ filePath: join(directory, "registry.json") }),
    auditStore: createFileAuditStore({ filePath: join(directory, "audit.jsonl") })
  };
}
