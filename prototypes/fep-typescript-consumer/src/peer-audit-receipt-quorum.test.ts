import test from "node:test";
import assert from "node:assert/strict";
import { peerAuditPublicationDigest, type PeerAuditExternalPublisher, type PeerAuditExternalReceipt,
  type PeerAuditPublicationPayload, type PeerAuditPublishedBundle } from "./peer-audit-transparency.js";
import { QuorumPeerAuditExternalPublisher } from "./peer-audit-receipt-quorum.js";

const payload = { schema: "aster-peer-audit-merkle-publication-v1", participant_id: "peer-audit:q",
  checkpoint: { statement: { tree_size: 1, merkle_root: "a".repeat(64) } },
  consistency_proof: null, inclusion_proofs: [] } as unknown as PeerAuditPublicationPayload;
function member(id: string, root = "a".repeat(64)): PeerAuditExternalPublisher {
  const value = { ...payload, checkpoint: { statement: { tree_size: 1, merkle_root: root } } } as PeerAuditPublicationPayload;
  const receipt = { statement: { publisher_id: id, participant_id: payload.participant_id,
    publication_sha256: peerAuditPublicationDigest(value), tree_size: 1, merkle_root: root } } as PeerAuditExternalReceipt;
  const bundle = { ...value, receipt } as PeerAuditPublishedBundle;
  return { publish: async () => receipt, fetchLatest: async () => bundle };
}
test("independent receipt quorum requires primary plus threshold durable acknowledgements", async () => {
  const quorum = new QuorumPeerAuditExternalPublisher({ members: [
    { id: "operator-a", publisher: member("operator-a") },
    { id: "operator-b", publisher: member("operator-b") },
    { id: "operator-c", publisher: member("operator-c") }
  ], quorum: 2, primaryPublisherId: "operator-a" });
  assert.equal((await quorum.publish(payload)).statement.publisher_id, "operator-a");
  assert.equal((await quorum.fetchLatest(payload.participant_id))?.receipt.statement.publisher_id, "operator-a");
});
test("independent receipt quorum fails closed on split-view and insufficient read quorum", async () => {
  const quorum = new QuorumPeerAuditExternalPublisher({ members: [
    { id: "operator-a", publisher: member("operator-a") },
    { id: "operator-b", publisher: member("operator-b", "b".repeat(64)) }
  ], quorum: 2, primaryPublisherId: "operator-a" });
  await assert.rejects(() => quorum.fetchLatest(payload.participant_id), /split-view detected/);
  const unavailable = new QuorumPeerAuditExternalPublisher({ members: [
    { id: "operator-a", publisher: { publish: async () => { throw new Error("offline"); }, fetchLatest: async () => { throw new Error("offline"); } } },
    { id: "operator-b", publisher: member("operator-b") }
  ], quorum: 2, primaryPublisherId: "operator-a" });
  await assert.rejects(() => unavailable.publish(payload), /quorum unavailable/);
});
