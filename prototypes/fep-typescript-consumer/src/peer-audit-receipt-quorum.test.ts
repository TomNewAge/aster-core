import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { peerAuditPublicationDigest, signPeerAuditExternalReceipt, type PeerAuditExternalPublisher,
  type PeerAuditPublicationPayload, type PeerAuditPublishedBundle } from "./peer-audit-transparency.js";
import { QuorumPeerAuditExternalPublisher } from "./peer-audit-receipt-quorum.js";

const payload = { schema: "aster-peer-audit-merkle-publication-v1", participant_id: "peer-audit:q",
  checkpoint: { statement: { tree_size: 1, merkle_root: "a".repeat(64) } },
  consistency_proof: null, inclusion_proofs: [] } as unknown as PeerAuditPublicationPayload;
const pem = (key: ReturnType<typeof generateKeyPairSync>["publicKey"]) =>
  key.export({ type: "spki", format: "pem" }).toString();
function member(id: string, root = "a".repeat(64)) {
  const keys = generateKeyPairSync("ed25519");
  const value = { ...payload, checkpoint: { statement: { tree_size: 1, merkle_root: root } } } as PeerAuditPublicationPayload;
  const receipt = signPeerAuditExternalReceipt({ schema: "aster-peer-audit-external-receipt-v1",
    publisher_id: id, participant_id: value.participant_id, publication_sha256: peerAuditPublicationDigest(value),
    tree_size: 1, merkle_root: root, issued_at: new Date().toISOString() }, keys.privateKey);
  const bundle = { ...value, receipt } as PeerAuditPublishedBundle;
  const publisher: PeerAuditExternalPublisher = { publish: async () => receipt, fetchLatest: async () => bundle };
  return { id, publisher, receiptPublicKeyPem: pem(keys.publicKey) };
}
test("independent receipt quorum requires primary plus threshold durable acknowledgements", async () => {
  const a = member("operator-a"), b = member("operator-b"), c = member("operator-c");
  const quorum = new QuorumPeerAuditExternalPublisher({ members: [a, b, c], quorum: 2, primaryPublisherId: "operator-a" });
  assert.equal((await quorum.publish(payload)).statement.publisher_id, "operator-a");
  assert.equal((await quorum.fetchLatest(payload.participant_id))?.receipt.statement.publisher_id, "operator-a");
});
test("independent receipt quorum verifies each signature and fails closed on split-view/outage", async () => {
  const a = member("operator-a"), b = member("operator-b", "b".repeat(64));
  const split = new QuorumPeerAuditExternalPublisher({ members: [a, b], quorum: 2, primaryPublisherId: "operator-a" });
  await assert.rejects(() => split.fetchLatest(payload.participant_id), /split-view detected/);
  const forgedBase = member("operator-b");
  const forged = { ...forgedBase, publisher: {
    publish: async (value: PeerAuditPublicationPayload) => ({
      ...await forgedBase.publisher.publish(value), signature: "Zm9yZ2Vk"
    }),
    fetchLatest: async (id: string) => {
      const latest = await forgedBase.publisher.fetchLatest(id);
      return latest ? { ...latest, receipt: { ...latest.receipt, signature: "Zm9yZ2Vk" } } : null;
    }
  } };
  const invalidSignature = new QuorumPeerAuditExternalPublisher({
    members: [a, forged], quorum: 2, primaryPublisherId: "operator-a"
  });
  await assert.rejects(() => invalidSignature.fetchLatest(payload.participant_id), /receipt signature/);
  const down = member("operator-c");
  const unavailable = new QuorumPeerAuditExternalPublisher({ members: [
    { ...a, publisher: { publish: async () => { throw new Error("offline"); }, fetchLatest: async () => { throw new Error("offline"); } } },
    down
  ], quorum: 2, primaryPublisherId: "operator-a" });
  await assert.rejects(() => unavailable.publish(payload), /quorum unavailable/);
});
