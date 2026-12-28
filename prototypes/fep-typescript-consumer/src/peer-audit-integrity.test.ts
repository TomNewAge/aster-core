import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PeerReliabilityStore, verifyPeerAuditBundle } from "./peer-reliability.js";

test("audit chain migrates legacy rows and verifies after database reopen", () => {
  const dir = mkdtempSync(join(tmpdir(), "aster-audit-"));
  const file = join(dir, "audit.sqlite");
  try {
    let db = new DatabaseSync(file);
    db.exec(`CREATE TABLE fep_peer_audit(
      id INTEGER PRIMARY KEY AUTOINCREMENT,peer_id TEXT NOT NULL,message_id TEXT,event TEXT NOT NULL,
      detail_json TEXT NOT NULL,occurred_at INTEGER NOT NULL
    )`);
    db.prepare("INSERT INTO fep_peer_audit(peer_id,message_id,event,detail_json,occurred_at) VALUES(?,?,?,?,?)")
      .run("peer:a","m1","legacy_event",'{"ok":true}',100);
    let store = new PeerReliabilityStore(db);
    assert.equal(store.verifyAuditIntegrity().valid, true);
    assert.equal(store.verifyAuditIntegrity().entries, 1);
    store.recordAudit("peer:a","m2","next_event",{ok:false},200);
    const exported = store.exportAuditBundle();
    assert.equal(verifyPeerAuditBundle(exported).valid, true);
    store.close();

    db = new DatabaseSync(file);
    store = new PeerReliabilityStore(db);
    assert.equal(store.verifyAuditIntegrity().valid, true);
    assert.equal(store.verifyAuditIntegrity().entries, 2);
    store.close();
  } finally { rmSync(dir,{recursive:true,force:true}); }
});

test("audit verification detects modified rows and startup fails closed", () => {
  const db = new DatabaseSync(":memory:");
  const store = new PeerReliabilityStore(db);
  store.recordAudit("peer:a","m1","event",{value:1},100);
  store.recordAudit("peer:a","m2","event",{value:2},200);
  db.prepare("UPDATE fep_peer_audit SET detail_json=? WHERE chain_seq=1").run('{"value":999}');
  assert.equal(store.verifyAuditIntegrity().reason, "event_hash_mismatch");
  assert.throws(() => new PeerReliabilityStore(db), /integrity verification failed at startup/);
  db.close();
});

test("audit verification detects interior deletion and sequence reordering", () => {
  const db = new DatabaseSync(":memory:");
  const store = new PeerReliabilityStore(db);
  store.recordAudit("peer:a","m1","event",{},100);
  store.recordAudit("peer:a","m2","event",{},200);
  store.recordAudit("peer:a","m3","event",{},300);
  db.prepare("DELETE FROM fep_peer_audit WHERE chain_seq=2").run();
  assert.equal(store.verifyAuditIntegrity().reason, "sequence_gap_or_reordering");
  db.close();

  const reordered = new DatabaseSync(":memory:");
  const second = new PeerReliabilityStore(reordered);
  second.recordAudit("peer:a","m1","event",{},100);
  second.recordAudit("peer:a","m2","event",{},200);
  reordered.prepare("UPDATE fep_peer_audit SET chain_seq=10 WHERE chain_seq=2").run();
  assert.equal(second.verifyAuditIntegrity().reason, "sequence_gap_or_reordering");
  reordered.close();
});

test("portable audit export verifies independently and detects tampering or rollback", () => {
  const store = new PeerReliabilityStore();
  store.recordAudit("peer:a","m1","created",{value:1},100);
  store.recordAudit("peer:a","m2","updated",{value:2},200);
  const bundle = store.exportAuditBundle();
  assert.equal(verifyPeerAuditBundle(bundle).valid, true);
  assert.equal(verifyPeerAuditBundle(bundle,bundle.checkpoint.headHash).valid, true);
  assert.equal(verifyPeerAuditBundle(bundle,"f".repeat(64)).reason, "external_checkpoint_mismatch");
  const changed = structuredClone(bundle);
  changed.entries[0].event = "rewritten";
  assert.equal(verifyPeerAuditBundle(changed).valid, false);
  const removedTail = structuredClone(bundle);
  removedTail.entries.pop();
  assert.equal(verifyPeerAuditBundle(removedTail).reason, "checkpoint_size_mismatch");
  store.close();
});

test("startup rejects a database head that rolls back behind an external checkpoint", () => {
  const dir = mkdtempSync(join(tmpdir(), "aster-audit-anchor-"));
  const file = join(dir, "audit.sqlite");
  try {
    let store = new PeerReliabilityStore(file);
    store.recordAudit("peer:a","m1","event",{ok:true},100);
    const trustedHead = store.verifyAuditIntegrity().headHash;
    store.close();
    const db = new DatabaseSync(file);
    assert.throws(() => new PeerReliabilityStore(db, { expectedAuditHeadHash: "f".repeat(64) }),
      /external_checkpoint_mismatch/);
    db.close();
    const reopened = new PeerReliabilityStore(file, { expectedAuditHeadHash: trustedHead });
    assert.equal(reopened.verifyAuditIntegrity(trustedHead).valid, true);
    reopened.close();
  } finally { rmSync(dir,{recursive:true,force:true}); }
});
