import test from "node:test";
import assert from "node:assert/strict";
import type { FepChange, FepChangeList, HumanityRecord } from "./client.js";
import { synchronizeChanges, type SyncTarget } from "./sync.js";

const record: HumanityRecord = {
  schema_version: "0.1", id: "https://sync.example/records/need/a", type: "need",
  publisher: { id: "https://sync.example/org", name: "Sync Participant" },
  title: "Need", summary: "Fixture", status: "active", visibility: "public",
  revision: 1, updated_at: "2026-12-01T00:00:00Z"
};

function change(sequence: number, operation: FepChange["operation"] = "upsert"): FepChange {
  return { sequence, key: `key-${sequence}`, id: `https://sync.example/records/need/${sequence}`,
    type: "need", operation, revision: sequence, updated_at: "2026-12-01T00:00:00Z" };
}

test("synchronizes pages, applies records and removals, and returns a resumable checkpoint", async () => {
  const pages: FepChangeList[] = [
    { protocol: "aster-fep" as const, protocol_version: "0.1" as const, items: [change(1), change(2, "withdrawn")],
      next_cursor: "page-2", checkpoint: "checkpoint-2" },
    { protocol: "aster-fep" as const, protocol_version: "0.1" as const, items: [change(3, "removed")],
      next_cursor: null, checkpoint: "checkpoint-3" }
  ];
  const calls: string[] = [];
  const target: SyncTarget = {
    upsert: (key) => { calls.push(`upsert:${key}`); },
    remove: (key, reason) => { calls.push(`${reason}:${key}`); }
  };
  const client = {
    listChanges: async ({ cursor }: { cursor?: string } = {}) => {
      if (cursor === undefined) return pages[0];
      assert.equal(cursor, "page-2");
      return pages[1];
    },
    getRecord: async () => ({ record, etag: '"v1"', notModified: false })
  };
  const result = await synchronizeChanges(client, target, "", { limit: 2, maxPages: 5 });
  assert.deepEqual(calls, ["upsert:key-1", "withdrawn:key-2", "removed:key-3"]);
  assert.equal(result.checkpoint, "checkpoint-3");
  assert.equal(result.eventsProcessed, 3);
  assert.equal(result.pagesProcessed, 2);
  assert.equal(result.hasMore, false);
});

test("bounds a synchronization pass and returns the last completed page checkpoint", async () => {
  let requested = 0;
  const client = {
    listChanges: async () => {
      requested += 1;
      return { protocol: "aster-fep" as const, protocol_version: "0.1" as const, items: [change(requested)],
        next_cursor: `cursor-${requested}`, checkpoint: `checkpoint-${requested}` };
    },
    getRecord: async () => ({ record, etag: undefined, notModified: false })
  };
  const target: SyncTarget = { upsert: () => undefined, remove: () => undefined };
  const result = await synchronizeChanges(client, target, "checkpoint-start", { maxPages: 2 });
  assert.equal(requested, 2);
  assert.equal(result.checkpoint, "checkpoint-2");
  assert.equal(result.hasMore, true);
});

test("does not return a new checkpoint when applying an event fails", async () => {
  const client = {
    listChanges: async () => ({ protocol: "aster-fep" as const, protocol_version: "0.1" as const,
      items: [change(1)], next_cursor: null, checkpoint: "checkpoint-1" }),
    getRecord: async () => ({ record, etag: undefined, notModified: false })
  };
  const target: SyncTarget = {
    upsert: () => { throw new Error("local storage unavailable"); },
    remove: () => undefined
  };
  await assert.rejects(() => synchronizeChanges(client, target, "checkpoint-old"), /local storage unavailable/);
});

test("rejects invalid page limits", async () => {
  const target: SyncTarget = { upsert: () => undefined, remove: () => undefined };
  const client = { listChanges: async () => { throw new Error("must not be called"); },
    getRecord: async () => ({ record, etag: undefined, notModified: false }) };
  await assert.rejects(() => synchronizeChanges(client, target, "", { limit: 0 }), RangeError);
});

test("does not re-add a record that was withdrawn after its upsert event", async () => {
  const latest = { ...record, status: "withdrawn" };
  const client = {
    listChanges: async () => ({ protocol: "aster-fep" as const, protocol_version: "0.1" as const,
      items: [change(1, "upsert")], next_cursor: null, checkpoint: "checkpoint-1" }),
    getRecord: async () => ({ record: latest, etag: undefined, notModified: false })
  };
  const calls: string[] = [];
  const target: SyncTarget = {
    upsert: (key) => { calls.push(`upsert:${key}`); },
    remove: (key, reason) => { calls.push(`${reason}:${key}`); }
  };
  await synchronizeChanges(client, target, "");
  assert.deepEqual(calls, ["withdrawn:key-1"]);
});


test("records applied event provenance only after a local operation succeeds", async () => {
  const events: Array<{ sequence: number; appliedAs: string; result: string }> = [];
  const client = {
    listChanges: async () => ({ protocol: "aster-fep" as const, protocol_version: "0.1" as const,
      items: [change(10), change(11, "withdrawn")], next_cursor: null, checkpoint: "cp-11" }),
    getRecord: async () => ({ record, etag: undefined, notModified: false })
  };
  const target: SyncTarget = { upsert: () => undefined, remove: () => undefined };
  const result = await synchronizeChanges(client, target, "", {
    onEventApplied: ({ change: item, appliedAs, result }) => { events.push({ sequence: item.sequence, appliedAs, result }); }
  });
  assert.equal(result.eventsProcessed, 2);
  assert.deepEqual(events, [{ sequence: 10, appliedAs: "upsert", result: "applied" }, { sequence: 11, appliedAs: "withdrawn", result: "applied" }]);
});

test("does not report an event as applied when the local operation fails", async () => {
  let journalCalls = 0;
  const client = {
    listChanges: async () => ({ protocol: "aster-fep" as const, protocol_version: "0.1" as const,
      items: [change(12)], next_cursor: null, checkpoint: "cp-12" }),
    getRecord: async () => ({ record, etag: undefined, notModified: false })
  };
  const target: SyncTarget = { upsert: () => { throw new Error("write failed"); }, remove: () => undefined };
  await assert.rejects(() => synchronizeChanges(client, target, "", {
    onEventApplied: () => { journalCalls += 1; }
  }), /write failed/);
  assert.equal(journalCalls, 0);
});


test("marks a stale local operation as ignored rather than applied", async () => {
  const client = { listChanges: async () => ({ protocol: "aster-fep" as const, protocol_version: "0.1" as const, items: [change(12)], next_cursor: null, checkpoint: "cp-12" }), getRecord: async () => ({ record, etag: undefined, notModified: false }) };
  const target: SyncTarget = { upsert: () => false, remove: () => false };
  const events: string[] = [];
  await synchronizeChanges(client, target, "", { onEventApplied: ({ result }) => { events.push(result); } });
  assert.deepEqual(events, ["ignored_stale"]);
});
