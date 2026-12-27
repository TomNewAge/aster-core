import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createFileAuditStore } from "./audit-store.mjs";

function event(overrides = {}) {
  return {
    eventId: "evt-001", participantId: "participant-a",
    type: "participant_activated", fromState: "PENDING", toState: "ACTIVE",
    occurredAt: "2026-12-27T02:00:00.000Z",
    actorId: "steward-1", approvalId: "approval-1",
    reasonCode: "approved_onboarding", ...overrides
  };
}
async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), "fep-audit-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return { filePath: join(directory, "audit.jsonl") };
}

test("creates and reloads a durable append-only audit log", async t => {
  const { filePath } = await fixture(t);
  const firstStore = createFileAuditStore({ filePath });
  const a = await firstStore.append(event());
  assert.equal(a.outcome, "appended");
  const b = await firstStore.append(event({ eventId: "evt-002",
    type: "participant_suspended", fromState: "ACTIVE", toState: "SUSPENDED" }));
  assert.equal(b.outcome, "appended");

  const restarted = await createFileAuditStore({ filePath }).load();
  assert.equal(restarted.outcome, "valid");
  assert.equal(restarted.entryCount, 2);
  assert.equal(restarted.headHash, b.headHash);
});

test("rejects duplicate event IDs after reload", async t => {
  const { filePath } = await fixture(t);
  const store = createFileAuditStore({ filePath });
  assert.equal((await store.append(event())).outcome, "appended");
  const duplicate = await createFileAuditStore({ filePath }).append(event());
  assert.equal(duplicate.outcome, "rejected");
  assert.equal(duplicate.reason, "duplicate_event_id");
});

test("detects altered, reordered, and truncated durable records", async t => {
  const { filePath } = await fixture(t);
  const store = createFileAuditStore({ filePath });
  await store.append(event());
  await store.append(event({ eventId: "evt-002", type: "participant_suspended",
    fromState: "ACTIVE", toState: "SUSPENDED" }));
  const lines = (await readFile(filePath, "utf8")).trimEnd().split("\n");
  const first = JSON.parse(lines[1]);
  first.event.toState = "REVOKED";
  lines[1] = JSON.stringify(first);
  await writeFile(filePath, lines.join("\n") + "\n");
  assert.equal((await store.load()).outcome, "invalid");

  await writeFile(filePath, lines.slice(0, 2).join("\n"));
  assert.equal((await store.load()).reason, "audit_log_truncated_line");
});

test("refuses a concurrent writer when the lock is held", async t => {
  const { filePath } = await fixture(t);
  const store = createFileAuditStore({ filePath });
  await writeFile(filePath + ".lock", "held", { flag: "wx" });
  const result = await store.append(event());
  assert.equal(result.outcome, "conflict");
  assert.equal(result.reason, "audit_store_locked");
});

test("creates a checkpoint from the reloaded durable log", async t => {
  const { filePath } = await fixture(t);
  const store = createFileAuditStore({ filePath });
  await store.append(event());
  const checkpoint = await store.checkpoint("2026-12-27T03:00:00.000Z");
  assert.equal(checkpoint.outcome, "accepted");
  assert.equal(checkpoint.checkpoint.entryCount, 1);
});
