import test from "node:test";
import assert from "node:assert/strict";
import type { FepChangeList, HumanityRecord } from "./client.js";
import { SyncCoordinator } from "./coordinator.js";
import { SqliteSyncStore } from "./sqlite-store.js";

const record: HumanityRecord = {
  schema_version: "0.1", id: "https://a.example/records/need/one", type: "need",
  publisher: { id: "https://a.example", name: "A" }, title: "Need one", summary: "Fixture",
  status: "active", visibility: "public", revision: 1, updated_at: "2026-12-28T00:00:00Z"
};

function client(page: FepChangeList, fail = false) {
  return {
    listChanges: async () => {
      if (fail) throw new Error("participant unavailable");
      return page;
    },
    getRecord: async () => ({ record, etag: undefined, notModified: false })
  };
}

test("synchronizes participants independently and saves only successful checkpoints", async () => {
  const store = new SqliteSyncStore();
  const coordinator = new SyncCoordinator(store);
  const emptyPage: FepChangeList = {
    protocol: "aster-fep", protocol_version: "0.1", items: [],
    next_cursor: null, checkpoint: "checkpoint-a"
  };
  coordinator.register({ id: "https://a.example", client: client(emptyPage) });
  coordinator.register({ id: "https://b.example", client: client(emptyPage, true) });
  store.saveCheckpoint("https://b.example", "checkpoint-before-failure");

  const results = await coordinator.synchronizeAll();
  assert.deepEqual(results.map((result) => result.status), ["success", "error"]);
  assert.equal(store.getCheckpoint("https://a.example"), "checkpoint-a");
  assert.equal(store.getCheckpoint("https://b.example"), "checkpoint-before-failure");
  store.close();
});

test("rejects unknown participants and supports unregistering", async () => {
  const store = new SqliteSyncStore();
  const coordinator = new SyncCoordinator(store);
  const unknown = await coordinator.synchronizeParticipant("https://unknown.example");
  assert.equal(unknown.status, "error");
  coordinator.register({
    id: "https://a.example",
    client: client({ protocol: "aster-fep", protocol_version: "0.1", items: [],
      next_cursor: null, checkpoint: "cp" })
  });
  assert.deepEqual(coordinator.listParticipants(), ["https://a.example"]);
  assert.equal(coordinator.unregister("https://a.example"), true);
  assert.deepEqual(coordinator.listParticipants(), []);
  store.close();
});

test("coalesces overlapping synchronization requests for the same participant", async () => {
  const store = new SqliteSyncStore();
  const coordinator = new SyncCoordinator(store);
  let requests = 0;
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  coordinator.register({
    id: "https://a.example",
    client: {
      listChanges: async () => {
        requests += 1;
        await gate;
        return { protocol: "aster-fep", protocol_version: "0.1", items: [],
          next_cursor: null, checkpoint: "cp" };
      },
      getRecord: async () => ({ record, etag: undefined, notModified: false })
    }
  });
  const first = coordinator.synchronizeParticipant("https://a.example");
  const second = coordinator.synchronizeParticipant("https://a.example");
  release();
  const [a, b] = await Promise.all([first, second]);
  assert.equal(requests, 1);
  assert.deepEqual(a, b);
  store.close();
});

test("persists failure health and defers retries until exponential backoff expires", async () => {
  const store = new SqliteSyncStore();
  const coordinator = new SyncCoordinator(store);
  let requests = 0;
  coordinator.register({
    id: "https://offline.example",
    client: {
      listChanges: async () => { requests += 1; throw new Error("network timeout"); },
      getRecord: async () => ({ record, etag: undefined, notModified: false })
    }
  });
  const first = await coordinator.synchronizeParticipant("https://offline.example", {
    now: () => 10_000, baseRetryDelayMs: 1_000, maxRetryDelayMs: 8_000
  });
  assert.equal(first.status, "error");
  assert.equal(coordinator.getHealth("https://offline.example").consecutiveFailures, 1);
  assert.equal(coordinator.getHealth("https://offline.example").nextRetryAt, new Date(11_000).toISOString());

  const deferred = await coordinator.synchronizeParticipant("https://offline.example", {
    now: () => 10_500, baseRetryDelayMs: 1_000, maxRetryDelayMs: 8_000
  });
  assert.equal(deferred.status, "deferred");
  assert.equal(requests, 1);

  const forced = await coordinator.synchronizeParticipant("https://offline.example", {
    force: true, now: () => 10_500, baseRetryDelayMs: 1_000, maxRetryDelayMs: 8_000
  });
  assert.equal(forced.status, "error");
  assert.equal(coordinator.getHealth("https://offline.example").consecutiveFailures, 2);
  assert.equal(requests, 2);
  store.close();
});

test("successful synchronization clears failure state and retry schedule", async () => {
  const store = new SqliteSyncStore();
  const coordinator = new SyncCoordinator(store);
  let unavailable = true;
  coordinator.register({
    id: "https://flaky.example",
    client: {
      listChanges: async () => {
        if (unavailable) throw new Error("temporary outage");
        return { protocol: "aster-fep", protocol_version: "0.1", items: [],
          next_cursor: null, checkpoint: "recovered-checkpoint" };
      },
      getRecord: async () => ({ record, etag: undefined, notModified: false })
    }
  });
  await coordinator.synchronizeParticipant("https://flaky.example", {
    now: () => 20_000, baseRetryDelayMs: 1_000
  });
  unavailable = false;
  const success = await coordinator.synchronizeParticipant("https://flaky.example", {
    force: true, now: () => 22_000
  });
  assert.equal(success.status, "success");
  const health = coordinator.getHealth("https://flaky.example");
  assert.equal(health.consecutiveFailures, 0);
  assert.equal(health.nextRetryAt, null);
  assert.equal(health.lastError, null);
  assert.equal(health.lastSuccessAt, new Date(22_000).toISOString());
  store.close();
});
