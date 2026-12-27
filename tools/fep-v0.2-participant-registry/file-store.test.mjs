import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createFileParticipantRegistryStore } from "./file-store.mjs";
import { registerParticipant } from "./registry.mjs";

const metadata = {
  participantId: "participant-a", origin: "https://node-a.example",
  jwksUri: "https://node-a.example/.well-known/jwks.json",
  keyFingerprint: "A".repeat(43), registeredAt: "2026-12-27T00:00:00.000Z"
};
async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), "fep-registry-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return { directory, filePath: join(directory, "registry.json") };
}

test("loads an empty registry when no durable file exists", async t => {
  const { filePath } = await fixture(t);
  const store = createFileParticipantRegistryStore({ filePath });
  const result = await store.load();
  assert.equal(result.outcome, "valid");
  assert.equal(result.revision, 0);
  assert.deepEqual(result.registry, { participants: [], events: [] });
});

test("persists and reloads a registered participant across store instances", async t => {
  const { filePath } = await fixture(t);
  const initial = createFileParticipantRegistryStore({ filePath });
  const loaded = await initial.load();
  const registered = registerParticipant(loaded.registry, metadata);
  assert.equal(registered.outcome, "accepted");
  assert.deepEqual(await initial.save(registered.registry, loaded.revision),
    { outcome: "saved", revision: 1 });

  const restarted = createFileParticipantRegistryStore({ filePath });
  const restored = await restarted.load();
  assert.equal(restored.outcome, "valid");
  assert.equal(restored.revision, 1);
  assert.equal(restored.registry.participants[0].participantId, "participant-a");
  assert.equal(restored.registry.participants[0].state, "PENDING");
});

test("rejects stale optimistic revisions without overwriting newer state", async t => {
  const { filePath } = await fixture(t);
  const store = createFileParticipantRegistryStore({ filePath });
  const first = await store.load();
  const registered = registerParticipant(first.registry, metadata);
  assert.equal((await store.save(registered.registry, 0)).outcome, "saved");
  const stale = await store.save({ participants: [], events: [] }, 0);
  assert.equal(stale.outcome, "conflict");
  assert.equal(stale.reason, "revision_mismatch");
  assert.equal((await store.load()).registry.participants.length, 1);
});

test("fails closed when the durable snapshot checksum is altered", async t => {
  const { filePath } = await fixture(t);
  const store = createFileParticipantRegistryStore({ filePath });
  const first = await store.load();
  const registered = registerParticipant(first.registry, metadata);
  await store.save(registered.registry, 0);
  const envelope = JSON.parse(await readFile(filePath, "utf8"));
  envelope.registry.participants[0].state = "REVOKED";
  await writeFile(filePath, JSON.stringify(envelope));
  const result = await store.load();
  assert.equal(result.outcome, "invalid");
  assert.equal(result.reason, "store_checksum_mismatch");
});

test("refuses a concurrent writer while the lock is held", async t => {
  const { filePath } = await fixture(t);
  const store = createFileParticipantRegistryStore({ filePath });
  const first = await store.load();
  const registered = registerParticipant(first.registry, metadata);
  await writeFile(filePath + ".lock", "held by another writer", { flag: "wx" });
  const result = await store.save(registered.registry, 0);
  assert.equal(result.outcome, "conflict");
  assert.equal(result.reason, "store_locked");
});
