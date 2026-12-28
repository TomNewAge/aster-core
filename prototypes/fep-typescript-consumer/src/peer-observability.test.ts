import test from "node:test";
import assert from "node:assert/strict";
import { PeerReliability, PeerReliabilityStore } from "./peer-reliability.js";
import { PeerGovernance } from "./peer-observability.js";

test("peer health detects silence, backlog, dead letters and recent failures", async () => {
  let now = 10_000;
  const store = new PeerReliabilityStore();
  const reliability = new PeerReliability(store, { now: () => now, maxAttempts: 1, circuitFailureThreshold: 1 });
  const governance = new PeerGovernance(store, { now: () => now, thresholds: { silentAfterMs: 500, pendingWarning: 2, deadWarning: 1, failureWindowMs: 500 }, reliability });
  reliability.enqueue("peer:busy", "b1", {});
  reliability.enqueue("peer:busy", "b2", {});
  reliability.enqueue("peer:quiet", "q1", {});
  assert.equal(governance.inspectPeer("peer:quiet").health, "silent");
  assert.ok(governance.inspectPeer("peer:busy").reasons.includes("pending_backlog"));
  await reliability.processOne("worker", async () => { throw new Error("offline"); });
  const failed = governance.inspectPeer("peer:busy");
  assert.equal(failed.health, "degraded");
  assert.ok(failed.reasons.includes("dead_letters_present"));
  assert.ok(failed.reasons.includes("circuit_open"));
  const summary = governance.summary();
  assert.equal(summary.peers, 2);
  assert.equal(summary.dead, 1);
  assert.equal(summary.pending, 2);
  store.close();
});

test("governance persists incident transitions and resolves recovered incidents", async () => {
  let now = 1_000;
  const store = new PeerReliabilityStore();
  const reliability = new PeerReliability(store, { now: () => now, maxAttempts: 2, circuitFailureThreshold: 4 });
  const governance = new PeerGovernance(store, { now: () => now, thresholds: { silentAfterMs: 100, pendingWarning: 5 } });
  reliability.enqueue("peer:one", "m1", {});
  await reliability.processOne("worker", async () => { throw new Error("temporary"); });
  const opened = governance.evaluate();
  assert.equal(opened.length, 1);
  assert.equal(opened[0].to, "degraded");
  assert.equal(governance.incidents("peer:one", false).length, 1);
  now += 1_000;
  const silent = governance.evaluate();
  assert.equal(silent.length, 1);
  assert.equal(silent[0].to, "silent");
  assert.equal(governance.incidents("peer:one").length, 2);
  assert.equal(governance.incidents("peer:one")[1].resolvedAt, now);
  store.close();
});

test("operator can manually replay a dead letter and action is audited", async () => {
  let now = 5_000;
  const store = new PeerReliabilityStore();
  const reliability = new PeerReliability(store, { now: () => now, maxAttempts: 1 });
  const governance = new PeerGovernance(store, { now: () => now });
  reliability.enqueue("peer:replay", "m-dead", { value: 42 });
  const failed = await reliability.processOne("worker", async () => {
    throw Object.assign(new Error("invalid schema"), { retryable: false });
  });
  assert.equal(failed.status, "dead");
  assert.equal(governance.deadLetters("peer:replay").length, 1);
  const replayed = governance.retryDeadLetter("peer:replay", "m-dead");
  assert.equal(replayed.state, "pending");
  assert.equal(replayed.attempts, 0);
  assert.equal(governance.audit("peer:replay").some(x => x.event === "dead_letter_manual_replay"), true);
  now += 1;
  assert.equal((await reliability.processOne("worker", async () => {})).status, "delivered");
  assert.equal(governance.summary().delivered, 1);
  store.close();
});

test("retry, circuit and delivery decisions are durably audited", async () => {
  let now = 20_000;
  const store = new PeerReliabilityStore();
  const reliability = new PeerReliability(store, { now: () => now, circuitFailureThreshold: 1, circuitResetMs: 100, baseDelayMs: 10, maxDelayMs: 10, jitterRatio: 0 });
  const governance = new PeerGovernance(store, { now: () => now, reliability });
  reliability.enqueue("peer:audit", "m1", {});
  reliability.enqueue("peer:audit", "m2", {});
  assert.equal((await reliability.processOne("worker", async () => { throw new Error("network"); })).status, "retry_scheduled");
  assert.equal((await reliability.processOne("worker", async () => {})).status, "circuit_open");
  now += 100;
  assert.equal((await reliability.processOne("worker", async () => {})).status, "delivered");
  const events = governance.audit("peer:audit").map(x => x.event);
  assert.ok(events.includes("retry_scheduled"));
  assert.ok(events.includes("circuit_open_defer"));
  assert.ok(events.includes("delivery_succeeded"));
  store.close();
});
