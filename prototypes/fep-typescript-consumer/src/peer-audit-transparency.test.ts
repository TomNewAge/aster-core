import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, type KeyObject } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PeerReliabilityStore } from "./peer-reliability.js";
import { SqliteSyncStore } from "./sqlite-store.js";
import { signMerkleCheckpoint } from "./merkle-checkpoint.js";
import { merkleRoot, verifyMerkleInclusionProof } from "./merkle-transparency.js";
import {
  PeerAuditTransparencyService, peerAuditPublicationDigest, signPeerAuditExternalReceipt,
  type PeerAuditExternalPublisher, type PeerAuditPublishedBundle, type PeerAuditPublicationPayload
} from "./peer-audit-transparency.js";

const witnessPrivateKeys = new WeakMap<PeerAuditTransparencyService, KeyObject>();
const pem = (key: ReturnType<typeof generateKeyPairSync>["publicKey"]) => key.export({ type: "spki", format: "pem" }).toString();
function publisherFixture() {
  const keys = generateKeyPairSync("ed25519");
  const latest = new Map<string, PeerAuditPublishedBundle>();
  const publisher: PeerAuditExternalPublisher = {
    async publish(payload: PeerAuditPublicationPayload) {
      const statement = { schema: "aster-peer-audit-external-receipt-v1" as const, publisher_id: "external-witness",
        participant_id: payload.participant_id, publication_sha256: peerAuditPublicationDigest(payload),
        tree_size: payload.checkpoint.statement.tree_size, merkle_root: payload.checkpoint.statement.merkle_root,
        issued_at: "2026-12-29T10:00:00.000Z" };
      const receipt = signPeerAuditExternalReceipt(statement, keys.privateKey);
      latest.set(payload.participant_id, { ...payload, receipt });
      return receipt;
    },
    async fetchLatest(participantId) { return latest.get(participantId) ?? null; }
  };
  return { publisher, latest, publicKeyPem: pem(keys.publicKey), privateKey: keys.privateKey };
}
function service(source: PeerReliabilityStore, merkle: SqliteSyncStore, peerId: string,
  external: ReturnType<typeof publisherFixture>, now = () => new Date("2026-12-29T10:00:00.000Z"), existingWitnessPrivateKey?: KeyObject) {
  const participant = "peer-audit:" + peerId;
  const existingSet = merkle.getPolicyWitnessSet(participant, "audit-witness-v1");
  let privateKey: KeyObject;
  if (existingSet) {
    if (!existingWitnessPrivateKey) throw new Error("test must reuse the provisioned witness private key after restart");
    privateKey = existingWitnessPrivateKey;
  } else {
    const witness = generateKeyPairSync("ed25519");
    merkle.registerPolicyWitness(participant, "audit-w1", pem(witness.publicKey));
    merkle.createPolicyWitnessSet(participant, "audit-witness-v1", 1, ["audit-w1"]);
    privateKey = witness.privateKey;
  }
  const instance = new PeerAuditTransparencyService(source, merkle, { peerId, witnessSetVersion: "audit-witness-v1",
    witnesses: [{ witness_id: "audit-w1", private_key: privateKey }],
    publisherId: "external-witness", publisherPublicKeyPem: external.publicKeyPem,
    publisher: external.publisher, now });
  witnessPrivateKeys.set(instance, privateKey);
  return instance;
}

test("publishes per-peer audit entries with witness checkpoints, inclusion proofs and external receipts", async () => {
  const source = new PeerReliabilityStore(), merkle = new SqliteSyncStore(), external = publisherFixture();
  const a = service(source, merkle, "peer:a", external), b = service(source, merkle, "peer:b", external);
  await a.synchronizeOnStartup(); await b.synchronizeOnStartup();
  source.recordAudit("peer:a", "m1", "created", { value: 1 }, Date.parse("2026-12-29T09:00:00.000Z"));
  source.recordAudit("peer:b", "m2", "updated", { value: 2 }, Date.parse("2026-12-29T09:01:00.000Z"));
  const pa = await a.publish(), pb = await b.publish();
  assert.equal(pa.checkpoint.statement.tree_size, 1);
  assert.equal(pb.checkpoint.statement.tree_size, 1);
  assert.notEqual(pa.participant_id, pb.participant_id);
  assert.equal(a.getInclusionProof(1).proof.leaf_index, 0);
  assert.equal(verifyMerkleInclusionProof(a.getInclusionProof(1).proof, pa.checkpoint.statement.merkle_root), true);
  assert.equal(a.status().anchored, true);
  assert.equal(b.status().anchored, true);
  source.recordAudit("peer:a", "m3", "delivered", { ok: true }, Date.parse("2026-12-29T09:02:00.000Z"));
  const extended = await a.publish();
  assert.equal(extended.checkpoint.statement.tree_size, 2);
  assert.ok(extended.consistency_proof);
  assert.equal(a.status().trustedHead?.treeSize, 2);
  source.close(); merkle.close();
});

test("startup recovers the trusted head from the independently published receipt after process restart", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aster-audit-merkle-restart-"));
  const sourceFile = join(dir, "peer.sqlite"), merkleFile = join(dir, "merkle.sqlite"), external = publisherFixture();
  try {
    let source = new PeerReliabilityStore(sourceFile), merkle = new SqliteSyncStore(merkleFile);
    let s = service(source, merkle, "peer:restart", external);
    await s.synchronizeOnStartup();
    source.recordAudit("peer:restart", "m1", "created", { ok: true }, Date.parse("2026-12-29T09:00:00.000Z"));
    await s.publish();
    const savedWitnessPrivateKey = witnessPrivateKeys.get(s)!;
    source.close(); merkle.close();

    source = new PeerReliabilityStore(sourceFile); merkle = new SqliteSyncStore(merkleFile);
    s = service(source, merkle, "peer:restart", external, () => new Date("2026-12-29T10:00:00.000Z"), savedWitnessPrivateKey);
    const recovered = await s.synchronizeOnStartup();
    assert.equal(recovered.anchored, true);
    assert.equal(recovered.trustedHead?.treeSize, 1);
    assert.equal(s.getInclusionProof(1).proof.tree_size, 1);
    source.close(); merkle.close();
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("rejects rollback of the source audit history behind a published external checkpoint", async () => {
  const source = new PeerReliabilityStore(), merkle = new SqliteSyncStore(), external = publisherFixture();
  const s = service(source, merkle, "peer:rollback", external);
  await s.synchronizeOnStartup();
  source.recordAudit("peer:rollback", "m1", "created", { ok: true }, 100);
  await s.publish();
  source.db.prepare("DELETE FROM fep_peer_audit WHERE id=1").run();
  await assert.rejects(() => s.synchronizeOnStartup(), /source rollback detected/);
  source.close(); merkle.close();
});

test("startup fails closed on transparency tampering and missing external receipt", async () => {
  const source = new PeerReliabilityStore(), merkle = new SqliteSyncStore(), external = publisherFixture();
  const s = service(source, merkle, "peer:tamper", external);
  await s.synchronizeOnStartup();
  source.recordAudit("peer:tamper", "m1", "created", { ok: true }, 100);
  await s.publish();
  merkle.database.prepare("UPDATE fep_peer_audit_merkle_log SET subject_sha256=? WHERE participant_id=? AND sequence=1")
    .run("f".repeat(64), "peer-audit:peer:tamper");
  await assert.rejects(() => s.synchronizeOnStartup(), /source history mismatch|log invalid/);
  merkle.database.prepare("DELETE FROM fep_peer_audit_merkle_log WHERE participant_id=?").run("peer-audit:peer:tamper");
  external.latest.delete("peer-audit:peer:tamper");
  await assert.rejects(() => s.synchronizeOnStartup(), /external audit receipt unavailable/);
  source.close(); merkle.close();
});

test("rejects a same-size fork and a forged external receipt", async () => {
  const source = new PeerReliabilityStore(), merkle = new SqliteSyncStore(), external = publisherFixture();
  const s = service(source, merkle, "peer:fork", external);
  await s.synchronizeOnStartup();
  source.recordAudit("peer:fork", "m1", "created", { ok: true }, 100);
  const original = await s.publish();
  const forkStatement = { ...original.checkpoint.statement, merkle_root: "f".repeat(64) };
  const forkCheckpoint = signMerkleCheckpoint(forkStatement, "audit-witness-v1",
    [{ witness_id: "audit-w1", private_key: witnessPrivateKeys.get(s)! }]);
  const forkPayload: PeerAuditPublicationPayload = { ...original, checkpoint: forkCheckpoint };
  const forkReceipt = signPeerAuditExternalReceipt({
    schema: "aster-peer-audit-external-receipt-v1", publisher_id: "external-witness",
    participant_id: forkPayload.participant_id, publication_sha256: peerAuditPublicationDigest(forkPayload),
    tree_size: forkStatement.tree_size, merkle_root: forkStatement.merkle_root, issued_at: "2026-12-29T10:00:00.000Z"
  }, external.privateKey);
  assert.throws(() => s.acceptExternalPublication({ ...forkPayload, receipt: forkReceipt }), /does not match local Merkle prefix/);
  const forged = structuredClone(original);
  forged.receipt.signature = "Zm9yZ2Vk";
  assert.throws(() => s.acceptExternalPublication(forged), /receipt signature or digest invalid/);
  source.close(); merkle.close();
});
