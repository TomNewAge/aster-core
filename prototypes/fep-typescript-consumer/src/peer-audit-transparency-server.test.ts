import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { PeerReliabilityStore } from "./peer-reliability.js";
import { PeerGovernance } from "./peer-observability.js";
import { SqliteSyncStore } from "./sqlite-store.js";
import {
  PeerAuditTransparencyService, peerAuditPublicationDigest, signPeerAuditExternalReceipt,
  type PeerAuditExternalPublisher, type PeerAuditPublishedBundle, type PeerAuditPublicationPayload
} from "./peer-audit-transparency.js";
import { createPeerGovernanceServer, listenPeerGovernanceServer } from "./peer-governance-server.js";

const OPERATOR = "aster-operator-test-token-0123456789abcdef";
const ADMIN = "aster-administrator-test-token-0123456789abcdef";
const pem = (key: ReturnType<typeof generateKeyPairSync>["publicKey"]) => key.export({ type: "spki", format: "pem" }).toString();

test("peer governance API publishes, serves and verifies externally receipted Merkle audit proofs", async t => {
  const source = new PeerReliabilityStore(), merkle = new SqliteSyncStore();
  const witness = generateKeyPairSync("ed25519"), publisherKeys = generateKeyPairSync("ed25519");
  const participant = "peer-audit:peer:api";
  merkle.registerPolicyWitness(participant, "audit-w1", pem(witness.publicKey));
  merkle.createPolicyWitnessSet(participant, "audit-witness-v1", 1, ["audit-w1"]);
  const latest = new Map<string, PeerAuditPublishedBundle>();
  const publisher: PeerAuditExternalPublisher = {
    async publish(payload: PeerAuditPublicationPayload) {
      const receipt = signPeerAuditExternalReceipt({
        schema: "aster-peer-audit-external-receipt-v1", publisher_id: "external-witness",
        participant_id: payload.participant_id, publication_sha256: peerAuditPublicationDigest(payload),
        tree_size: payload.checkpoint.statement.tree_size, merkle_root: payload.checkpoint.statement.merkle_root,
        issued_at: "2026-12-29T10:00:00.000Z"
      }, publisherKeys.privateKey);
      latest.set(payload.participant_id, { ...payload, receipt });
      return receipt;
    },
    async fetchLatest(id) { return latest.get(id) ?? null; }
  };
  source.recordAudit("peer:api", "m1", "created", { ok: true }, 100);
  const transparency = new PeerAuditTransparencyService(source, merkle, {
    peerId: "peer:api", witnessSetVersion: "audit-witness-v1",
    witnesses: [{ witness_id: "audit-w1", private_key: witness.privateKey }],
    publisherId: "external-witness", publisherPublicKeyPem: pem(publisherKeys.publicKey), publisher,
    now: () => new Date("2026-12-29T10:00:00.000Z")
  });
  const governance = new PeerGovernance(source);
  const server = createPeerGovernanceServer(governance, {
    operatorToken: OPERATOR, operatorId: "operator", adminToken: ADMIN, adminId: "admin",
    auditTransparency: transparency
  });
  const address = await listenPeerGovernanceServer(server);
  t.after(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()));
    source.close(); merkle.close();
  });
  const base = `http://${address.host}:${address.port}/peer-governance/api/audit/transparency`;
  const operatorHeaders = { Authorization: "Bearer " + OPERATOR };
  const adminHeaders = { Authorization: "Bearer " + ADMIN };
  const status = await fetch(base + "/status", { headers: operatorHeaders });
  assert.equal(status.status, 200);
  assert.equal((await status.json() as any).status.anchored, false);
  const denied = await fetch(base + "/publish", { method: "POST", headers: operatorHeaders });
  assert.equal(denied.status, 403);
  const published = await fetch(base + "/publish", { method: "POST", headers: adminHeaders });
  assert.equal(published.status, 200);
  const response = await published.json() as any;
  assert.equal(response.publication.receipt.statement.publisher_id, "external-witness");
  const proof = await fetch(base + "/proof?sequence=1", { headers: operatorHeaders });
  assert.equal(proof.status, 200);
  assert.equal((await proof.json() as any).proof.leaf_index, 0);
  const verified = await fetch(base + "/verify", { method: "POST",
    headers: { ...adminHeaders, "Content-Type": "application/json" }, body: JSON.stringify(response.publication) });
  assert.equal(verified.status, 200);
  assert.equal((await verified.json() as any).result.accepted, true);
});
