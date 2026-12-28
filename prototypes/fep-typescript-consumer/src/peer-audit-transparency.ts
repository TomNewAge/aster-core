import { createHash, createPublicKey, createPrivateKey, sign as signBytes, verify as verifyBytes, type KeyLike } from "node:crypto";
import type { PeerReliabilityStore, PeerAuditExportBundle } from "./peer-reliability.js";
import { verifyPeerAuditBundle } from "./peer-reliability.js";
import { SqliteSyncStore } from "./sqlite-store.js";
import {
  createSignedMerkleCheckpoint, type SignedMerkleCheckpoint,
  verifySignedMerkleCheckpoint
} from "./merkle-checkpoint.js";
import {
  createMerkleConsistencyProof, createMerkleInclusionProof, merkleRoot,
  verifyMerkleConsistencyProof, verifyMerkleInclusionProof,
  type MerkleConsistencyProof, type MerkleInclusionProof
} from "./merkle-transparency.js";
import { observeTrustedMerkleCheckpoint } from "./trusted-merkle-head.js";

const ZERO_HASH = "0".repeat(64);
const HEX = /^[a-f0-9]{64}$/;

export interface PeerAuditExternalReceiptStatement {
  schema: "aster-peer-audit-external-receipt-v1";
  publisher_id: string;
  participant_id: string;
  publication_sha256: string;
  tree_size: number;
  merkle_root: string;
  issued_at: string;
}
export interface PeerAuditExternalReceipt {
  statement: PeerAuditExternalReceiptStatement;
  signature: string;
}
export interface PeerAuditInclusionItem {
  audit_sequence: number;
  proof: MerkleInclusionProof;
}
export interface PeerAuditPublicationPayload {
  schema: "aster-peer-audit-merkle-publication-v1";
  participant_id: string;
  checkpoint: SignedMerkleCheckpoint;
  consistency_proof: MerkleConsistencyProof | null;
  inclusion_proofs: PeerAuditInclusionItem[];
}
export interface PeerAuditPublishedBundle extends PeerAuditPublicationPayload {
  receipt: PeerAuditExternalReceipt;
}
export interface PeerAuditExternalPublisher {
  /** Publishes the exact payload to an independently operated append-only receipt service. */
  publish(payload: PeerAuditPublicationPayload): Promise<PeerAuditExternalReceipt>;
  /** Returns the publisher's latest durable publication for this participant, or null at genesis. */
  fetchLatest(participantId: string): Promise<PeerAuditPublishedBundle | null>;
}
export interface PeerAuditTransparencyOptions {
  peerId: string;
  witnessSetVersion: string;
  witnesses: Array<{ witness_id: string; private_key: KeyLike | string }>;
  publisherId: string;
  publisherPublicKeyPem: string;
  publisher: PeerAuditExternalPublisher;
  now?: () => Date;
  checkpointTtlMs?: number;
}
export interface PeerAuditTransparencyStatus {
  participantId: string;
  peerId: string;
  auditEntries: number;
  transparencyEntries: number;
  trustedHead: { treeSize: number; logHeadHash: string; merkleRoot: string } | null;
  anchored: boolean;
}
type AuditLogEntry = {
  peerId: string; auditSequence: number; auditEventHash: string;
  sequence: number; eventType: "policy_bootstrap" | "policy_transition"; subjectSha256: string;
  occurredAt: string; previousHash: string; entryHash: string;
};
function sha(value: string): string { return createHash("sha256").update(value, "utf8").digest("hex"); }
function canonicalTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
}
export function serializePeerAuditExternalReceiptStatement(s: PeerAuditExternalReceiptStatement): string {
  const keys = ["schema", "publisher_id", "participant_id", "publication_sha256", "tree_size", "merkle_root", "issued_at"];
  if (!s || typeof s !== "object" || Object.keys(s).length !== keys.length || keys.some(k => !Object.hasOwn(s, k)) ||
      s.schema !== "aster-peer-audit-external-receipt-v1" ||
      typeof s.publisher_id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(s.publisher_id) ||
      typeof s.participant_id !== "string" || !s.participant_id.trim() ||
      !HEX.test(s.publication_sha256) || !Number.isSafeInteger(s.tree_size) || s.tree_size < 1 ||
      !HEX.test(s.merkle_root) || !canonicalTime(s.issued_at)) throw new TypeError("invalid peer audit external receipt statement");
  return JSON.stringify({ schema: s.schema, publisher_id: s.publisher_id, participant_id: s.participant_id,
    publication_sha256: s.publication_sha256, tree_size: s.tree_size, merkle_root: s.merkle_root, issued_at: s.issued_at });
}
export function peerAuditPublicationDigest(payload: PeerAuditPublicationPayload): string {
  return sha(JSON.stringify({ schema: payload.schema, participant_id: payload.participant_id,
    checkpoint: payload.checkpoint, consistency_proof: payload.consistency_proof, inclusion_proofs: payload.inclusion_proofs }));
}
export function verifyPeerAuditExternalReceipt(payload: PeerAuditPublicationPayload,
  receipt: PeerAuditExternalReceipt, expectedPublisherId: string, publicKeyPem: string): boolean {
  try {
    const key = createPublicKey(publicKeyPem);
    const statement = receipt.statement;
    if (key.asymmetricKeyType !== "ed25519" || statement.publisher_id !== expectedPublisherId ||
        statement.participant_id !== payload.participant_id ||
        statement.publication_sha256 !== peerAuditPublicationDigest(payload) ||
        statement.tree_size !== payload.checkpoint.statement.tree_size ||
        statement.merkle_root !== payload.checkpoint.statement.merkle_root ||
        typeof receipt.signature !== "string" || !/^[A-Za-z0-9_-]+$/.test(receipt.signature)) return false;
    return verifyBytes(null, Buffer.from(serializePeerAuditExternalReceiptStatement(statement)),
      key, Buffer.from(receipt.signature, "base64url"));
  } catch { return false; }
}

export function signPeerAuditExternalReceipt(statement: PeerAuditExternalReceiptStatement,
  privateKey: KeyLike | string): PeerAuditExternalReceipt {
  const key = typeof privateKey === "string" || Buffer.isBuffer(privateKey) ? createPrivateKey(privateKey) : privateKey;
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("external receipt signatures require Ed25519");
  return { statement, signature: signBytes(null, Buffer.from(serializePeerAuditExternalReceiptStatement(statement)), key).toString("base64url") };
}

export class PeerAuditTransparencyService {
  readonly participantId: string;
  private readonly now: () => Date;
  private readonly ttlMs: number;
  private readonly publisherKey: ReturnType<typeof createPublicKey>;
  private readonly source: PeerReliabilityStore;
  private readonly merkle: SqliteSyncStore;
  private readonly options: PeerAuditTransparencyOptions;

  constructor(source: PeerReliabilityStore, merkle: SqliteSyncStore, options: PeerAuditTransparencyOptions) {
    if (!options.peerId.trim() || !/^[A-Za-z0-9._:-]{1,128}$/.test(options.witnessSetVersion) ||
        !/^[A-Za-z0-9._:-]{1,128}$/.test(options.publisherId) || !options.witnesses.length)
      throw new TypeError("peer audit transparency identity, witness set or publisher is invalid");
    this.source = source; this.merkle = merkle; this.options = options;
    this.participantId = "peer-audit:" + options.peerId;
    this.now = options.now ?? (() => new Date());
    this.ttlMs = options.checkpointTtlMs ?? 90 * 24 * 60 * 60 * 1000;
    if (!Number.isSafeInteger(this.ttlMs) || this.ttlMs < 60_000 || this.ttlMs > 2 * 365 * 24 * 60 * 60 * 1000)
      throw new RangeError("invalid audit checkpoint lifetime");
    this.publisherKey = createPublicKey(options.publisherPublicKeyPem);
    if (this.publisherKey.asymmetricKeyType !== "ed25519") throw new TypeError("external publisher key must be Ed25519");
    this.merkle.database.exec(`
      CREATE TABLE IF NOT EXISTS fep_peer_audit_merkle_log(
        participant_id TEXT NOT NULL, sequence INTEGER NOT NULL, peer_id TEXT NOT NULL,
        audit_sequence INTEGER NOT NULL, audit_event_hash TEXT NOT NULL, subject_sha256 TEXT NOT NULL,
        occurred_at TEXT NOT NULL, previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL,
        PRIMARY KEY(participant_id,sequence), UNIQUE(participant_id,audit_sequence), UNIQUE(participant_id,entry_hash));
      CREATE TABLE IF NOT EXISTS fep_peer_audit_publications(
        participant_id TEXT NOT NULL, tree_size INTEGER NOT NULL, publication_json TEXT NOT NULL,
        created_at TEXT NOT NULL, PRIMARY KEY(participant_id,tree_size));
    `);
  }

  private adapter() {
    const self = this;
    return {
      listPolicyTransparencyLog(participantId: string): AuditLogEntry[] {
        if (participantId !== self.participantId) throw new Error("audit participant namespace mismatch");
        const rows = self.merkle.database.prepare("SELECT sequence,peer_id,audit_sequence,audit_event_hash,subject_sha256,occurred_at,previous_hash,entry_hash FROM fep_peer_audit_merkle_log WHERE participant_id=? ORDER BY sequence")
          .all(participantId) as any[];
        return rows.map(r => ({ sequence: Number(r.sequence), peerId: String(r.peer_id), auditSequence: Number(r.audit_sequence),
          auditEventHash: String(r.audit_event_hash), eventType: "policy_transition" as const, subjectSha256: String(r.subject_sha256),
          occurredAt: String(r.occurred_at), previousHash: String(r.previous_hash), entryHash: String(r.entry_hash) }));
      },
      verifyPolicyTransparencyLog(participantId: string) {
        const rows = this.listPolicyTransparencyLog(participantId);
        let previous = ZERO_HASH, expected = 1;
        for (const row of rows) {
          if (row.sequence !== expected) return { valid: false, entries: rows.length, reason: "sequence_gap" };
          if (row.previousHash !== previous) return { valid: false, entries: rows.length, reason: "previous_hash_mismatch" };
          const canonical = JSON.stringify({ participant_id: participantId, sequence: row.sequence,
            event_type: "peer_audit_event", subject_sha256: row.subjectSha256, occurred_at: row.occurredAt,
            previous_hash: row.previousHash });
          if (sha(canonical) !== row.entryHash) return { valid: false, entries: rows.length, reason: "entry_hash_mismatch" };
          previous = row.entryHash; expected++;
        }
        return { valid: true, entries: rows.length, reason: "valid" };
      },
      getPolicyWitnessSet(participantId: string, version: string) {
        if (participantId !== self.participantId) return null;
        return self.merkle.getPolicyWitnessSet(participantId, version);
      },
      getTrustedMerkleHead(participantId: string) { return self.merkle.getTrustedMerkleHead(participantId); },
      acceptTrustedMerkleHead(input: Parameters<SqliteSyncStore["acceptTrustedMerkleHead"]>[0]) {
        return self.merkle.acceptTrustedMerkleHead(input);
      },
      recordMerkleHeadEvent(input: Parameters<SqliteSyncStore["recordMerkleHeadEvent"]>[0]) {
        return self.merkle.recordMerkleHeadEvent(input);
      }
    };
  }

  private appendAuditEntries(): PeerAuditExportBundle["entries"] {
    const bundle = this.source.exportAuditBundle();
    const integrity = verifyPeerAuditBundle(bundle);
    if (!integrity.valid) throw new Error("peer audit source failed verification: " + integrity.reason);
    const entries = bundle.entries.filter(entry => entry.peerId === this.options.peerId);
    const existing = this.adapter().listPolicyTransparencyLog(this.participantId) as AuditLogEntry[];
    if (existing.length > entries.length) throw new Error("peer audit source rollback detected behind transparency log");
    for (let i = 0; i < existing.length; i++) {
      const row = existing[i], audit = entries[i];
      if (!audit || row.auditSequence !== audit.sequence || row.auditEventHash !== audit.eventHash ||
          row.subjectSha256 !== audit.eventHash || row.peerId !== this.options.peerId)
        throw new Error("peer audit transparency fork or source history mismatch");
    }
    this.merkle.database.exec("BEGIN IMMEDIATE");
    try {
      let previous = existing.at(-1)?.entryHash ?? ZERO_HASH;
      const insert = this.merkle.database.prepare("INSERT INTO fep_peer_audit_merkle_log(participant_id,sequence,peer_id,audit_sequence,audit_event_hash,subject_sha256,occurred_at,previous_hash,entry_hash) VALUES(?,?,?,?,?,?,?,?,?)");
      for (let i = existing.length; i < entries.length; i++) {
        const audit = entries[i], sequence = i + 1, occurredAt = new Date(audit.occurredAt).toISOString();
        const subjectSha256 = audit.eventHash;
        const canonical = JSON.stringify({ participant_id: this.participantId, sequence, event_type: "peer_audit_event",
          subject_sha256: subjectSha256, occurred_at: occurredAt, previous_hash: previous });
        const entryHash = sha(canonical);
        insert.run(this.participantId, sequence, this.options.peerId, audit.sequence, audit.eventHash,
          subjectSha256, occurredAt, previous, entryHash);
        previous = entryHash;
      }
      this.merkle.database.exec("COMMIT");
    } catch (error) { this.merkle.database.exec("ROLLBACK"); throw error; }
    const verification = this.adapter().verifyPolicyTransparencyLog(this.participantId);
    if (!verification.valid) throw new Error("peer audit Merkle source log invalid: " + verification.reason);
    return entries;
  }

  private verifyExternalReceipt(payload: PeerAuditPublicationPayload, receipt: PeerAuditExternalReceipt): boolean {
    return verifyPeerAuditExternalReceipt(payload, receipt, this.options.publisherId, this.options.publisherPublicKeyPem);
  }

  private validatePublication(bundle: PeerAuditPublishedBundle, now: Date): void {
    if (!bundle || bundle.schema !== "aster-peer-audit-merkle-publication-v1" ||
        bundle.participant_id !== this.participantId || !Array.isArray(bundle.inclusion_proofs))
      throw new Error("invalid external audit publication envelope");
    if (!this.verifyExternalReceipt(bundle, bundle.receipt)) throw new Error("external audit receipt signature or digest invalid");
    const adapter = this.adapter(), checkpoint = verifySignedMerkleCheckpoint(adapter, bundle.checkpoint, now);
    if (!checkpoint.valid) throw new Error("signed audit checkpoint invalid: " + checkpoint.reason);
    const statement = bundle.checkpoint.statement, rows = adapter.listPolicyTransparencyLog(this.participantId) as AuditLogEntry[];
    if (statement.participant_id !== this.participantId || statement.tree_size > rows.length)
      throw new Error("external audit checkpoint is ahead of local audit history");
    const prefix = rows.slice(0, statement.tree_size), hashes = prefix.map(row => row.entryHash);
    if (!prefix.length || prefix.at(-1)!.entryHash !== statement.log_head_hash || merkleRoot(hashes) !== statement.merkle_root)
      throw new Error("external audit checkpoint does not match local Merkle prefix");
    if (bundle.inclusion_proofs.length !== statement.tree_size) throw new Error("external audit publication must prove every included event");
    const seen = new Set<number>();
    for (const item of bundle.inclusion_proofs) {
      const index = item?.proof?.leaf_index;
      const row = typeof index === "number" && Number.isSafeInteger(index) ? prefix[index] : undefined;
      if (!item || !row || !item.proof || typeof index !== "number" || item.audit_sequence !== row.auditSequence || seen.has(index) ||
          item.proof.tree_size !== statement.tree_size || item.proof.leaf_hash !== row.entryHash ||
          !verifyMerkleInclusionProof(item.proof, statement.merkle_root))
        throw new Error("external audit inclusion proof invalid or incomplete");
      seen.add(index);
    }
    const current = this.merkle.getTrustedMerkleHead(this.participantId);
    if (!current && bundle.consistency_proof !== null) throw new Error("genesis audit checkpoint must not include a consistency proof");
    if (current && statement.tree_size > current.treeSize) {
      if (!bundle.consistency_proof || bundle.consistency_proof.old_tree_size !== current.treeSize ||
          bundle.consistency_proof.new_tree_size !== statement.tree_size ||
          !verifyMerkleConsistencyProof(bundle.consistency_proof, current.merkleRoot, statement.merkle_root))
        throw new Error("external audit checkpoint is not a proven append-only extension");
    }
  }

  private savePublication(bundle: PeerAuditPublishedBundle): void {
    const statement = bundle.checkpoint.statement, json = JSON.stringify(bundle);
    const prior = this.merkle.database.prepare("SELECT publication_json FROM fep_peer_audit_publications WHERE participant_id=? AND tree_size=?")
      .get(this.participantId, statement.tree_size) as { publication_json: string } | undefined;
    if (prior) {
      if (prior.publication_json !== json) throw new Error("conflicting external publication already stored for this tree size");
      return;
    }
    this.merkle.database.prepare("INSERT INTO fep_peer_audit_publications(participant_id,tree_size,publication_json,created_at) VALUES(?,?,?,?)")
      .run(this.participantId, statement.tree_size, json, this.now().toISOString());
  }

  async synchronizeOnStartup(): Promise<PeerAuditTransparencyStatus> {
    this.appendAuditEntries();
    const remote = await this.options.publisher.fetchLatest(this.participantId);
    const trusted = this.merkle.getTrustedMerkleHead(this.participantId);
    const local = this.merkle.database.prepare("SELECT COUNT(*) AS count FROM fep_peer_audit_publications WHERE participant_id=?")
      .get(this.participantId) as { count: number };
    if (!remote) {
      if (trusted || Number(local.count) > 0) throw new Error("external audit receipt unavailable; refusing startup with an unverified trusted head");
      return this.status();
    }
    this.acceptExternalPublication(remote);
    return this.status();
  }

  async publish(): Promise<PeerAuditPublishedBundle> {
    this.appendAuditEntries();
    const adapter = this.adapter(), rows = adapter.listPolicyTransparencyLog(this.participantId) as AuditLogEntry[];
    if (!rows.length) throw new Error("no peer audit events are available to anchor");
    const current = this.merkle.getTrustedMerkleHead(this.participantId);
    if (current && current.treeSize === rows.length) {
      const latest = await this.options.publisher.fetchLatest(this.participantId);
      if (!latest) throw new Error("trusted audit head exists but external publisher has no receipt");
      this.acceptExternalPublication(latest);
      return latest;
    }
    if (current && current.treeSize > rows.length) throw new Error("local audit Merkle log is behind its trusted head");
    const hashes = rows.map(row => row.entryHash), issuedAt = this.now();
    const expiresAt = new Date(issuedAt.getTime() + this.ttlMs);
    const checkpoint = createSignedMerkleCheckpoint(adapter, this.participantId, this.options.witnessSetVersion,
      this.options.witnesses, issuedAt.toISOString(), expiresAt.toISOString());
    const consistency = current ? createMerkleConsistencyProof(hashes, current.treeSize) : null;
    const payload: PeerAuditPublicationPayload = {
      schema: "aster-peer-audit-merkle-publication-v1", participant_id: this.participantId, checkpoint,
      consistency_proof: consistency,
      inclusion_proofs: rows.map((row, index) => ({ audit_sequence: row.auditSequence,
        proof: createMerkleInclusionProof(hashes, index) }))
    };
    const receipt = await this.options.publisher.publish(payload);
    const bundle: PeerAuditPublishedBundle = { ...payload, receipt };
    this.acceptExternalPublication(bundle);
    return bundle;
  }

  acceptExternalPublication(bundle: PeerAuditPublishedBundle): { accepted: boolean; status: string; treeSize: number; merkleRoot: string } {
    this.validatePublication(bundle, this.now());
    this.savePublication(bundle);
    const result = observeTrustedMerkleCheckpoint(this.adapter() as any, bundle.checkpoint,
      bundle.consistency_proof, this.now());
    if (!result.accepted) throw new Error("external audit checkpoint rejected: " + result.reason);
    return { accepted: true, status: result.status, treeSize: result.head.treeSize, merkleRoot: result.head.merkleRoot };
  }

  getInclusionProof(auditSequence: number): { checkpoint: SignedMerkleCheckpoint; proof: MerkleInclusionProof; receipt: PeerAuditExternalReceipt } {
    if (!Number.isSafeInteger(auditSequence) || auditSequence < 1) throw new RangeError("audit sequence must be positive");
    const head = this.merkle.getTrustedMerkleHead(this.participantId);
    if (!head) throw new Error("peer audit has no externally trusted checkpoint");
    const bundle = JSON.parse(head.checkpointJson) as SignedMerkleCheckpoint;
    const publicationRow = this.merkle.database.prepare("SELECT publication_json FROM fep_peer_audit_publications WHERE participant_id=? AND tree_size=?")
      .get(this.participantId, head.treeSize) as { publication_json: string } | undefined;
    if (!publicationRow) throw new Error("trusted audit publication receipt is missing");
    const publication = JSON.parse(publicationRow.publication_json) as PeerAuditPublishedBundle;
    this.validatePublication(publication, this.now());
    const rows = this.adapter().listPolicyTransparencyLog(this.participantId) as AuditLogEntry[];
    const index = rows.slice(0, head.treeSize).findIndex(row => row.auditSequence === auditSequence);
    if (index < 0) throw new Error("audit event is not included in the trusted checkpoint");
    return { checkpoint: bundle, proof: createMerkleInclusionProof(rows.slice(0, head.treeSize).map(row => row.entryHash), index),
      receipt: publication.receipt };
  }

  status(): PeerAuditTransparencyStatus {
    const auditEntries = this.source.exportAuditBundle().entries.filter(entry => entry.peerId === this.options.peerId).length;
    const rows = this.adapter().listPolicyTransparencyLog(this.participantId);
    const head = this.merkle.getTrustedMerkleHead(this.participantId);
    return { participantId: this.participantId, peerId: this.options.peerId, auditEntries, transparencyEntries: rows.length,
      trustedHead: head ? { treeSize: head.treeSize, logHeadHash: head.logHeadHash, merkleRoot: head.merkleRoot } : null,
      anchored: !!head && head.treeSize <= rows.length };
  }
}
