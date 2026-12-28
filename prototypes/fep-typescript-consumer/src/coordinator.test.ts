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
