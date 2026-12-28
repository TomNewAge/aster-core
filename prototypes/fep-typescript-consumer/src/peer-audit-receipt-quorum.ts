import {
  peerAuditPublicationDigest, verifyPeerAuditExternalReceipt, type PeerAuditExternalPublisher, type PeerAuditExternalReceipt,
  type PeerAuditPublicationPayload, type PeerAuditPublishedBundle
} from "./peer-audit-transparency.js";

export interface QuorumPublisherMember {
  id: string;
  publisher: PeerAuditExternalPublisher;
}
export interface QuorumPeerAuditExternalPublisherOptions {
  members: QuorumPublisherMember[];
  quorum: number;
  primaryPublisherId: string;
}

/**
 * Fans out each checkpoint to independently operated receipt services.
 * A write is successful only when the configured quorum and the pinned
 * primary both persist it. Reads compare every available head and fail closed
 * on any disagreement (including null-vs-present).
 */
export class QuorumPeerAuditExternalPublisher implements PeerAuditExternalPublisher {
  private readonly members: QuorumPublisherMember[];
  private readonly quorum: number;
  private readonly primary: QuorumPublisherMember;

  constructor(options: QuorumPeerAuditExternalPublisherOptions) {
    if (!Array.isArray(options.members) || options.members.length < 2 ||
        new Set(options.members.map(m => m.id)).size !== options.members.length ||
        options.members.some(m => !/^[A-Za-z0-9._:-]{1,128}$/.test(m.id) || !m.publisher || typeof m.receiptPublicKeyPem !== "string" || !m.receiptPublicKeyPem.includes("PUBLIC KEY")) ||
        !Number.isSafeInteger(options.quorum) || options.quorum < 2 || options.quorum > options.members.length)
      throw new TypeError("independent receipt quorum configuration is invalid");
    this.members = [...options.members];
    this.quorum = options.quorum;
    const primary = this.members.find(m => m.id === options.primaryPublisherId);
    if (!primary) throw new TypeError("primary receipt publisher must be a configured quorum member");
    this.primary = primary;
  }

  async publish(payload: PeerAuditPublicationPayload): Promise<PeerAuditExternalReceipt> {
    const settled = await Promise.allSettled(this.members.map(async member => ({
      member, receipt: await member.publisher.publish(payload)
    })));
    const successes = settled.flatMap(result => result.status === "fulfilled" ? [result.value] : []);
    const primary = successes.find(result => result.member.id === this.primary.id);
    if (successes.length < this.quorum || !primary)
      throw new Error("independent receipt quorum unavailable: " + successes.length + "/" + this.quorum +
        " durable acknowledgements; primary receipt " + (primary ? "available" : "missing"));
    for (const result of successes) {
      const statement = result.receipt.statement;
      if (!verifyPeerAuditExternalReceipt(payload, result.receipt, result.member.id, result.member.receiptPublicKeyPem) ||\n          statement.publisher_id !== result.member.id || statement.participant_id !== payload.participant_id ||
          statement.publication_sha256 !== peerAuditPublicationDigest(payload) ||
          statement.tree_size !== payload.checkpoint.statement.tree_size ||
          statement.merkle_root !== payload.checkpoint.statement.merkle_root)
        throw new Error("independent receipt member acknowledged a different checkpoint");
    }
    return primary.receipt;
  }

  async fetchLatest(participantId: string): Promise<PeerAuditPublishedBundle | null> {
    const settled = await Promise.allSettled(this.members.map(async member => ({
      member, bundle: await member.publisher.fetchLatest(participantId)
    })));
    const successes = settled.flatMap(result => result.status === "fulfilled" ? [result.value] : []);
    if (successes.length < this.quorum)
      throw new Error("independent receipt read quorum unavailable: " + successes.length + "/" + this.quorum);
    const primary = successes.find(result => result.member.id === this.primary.id);
    if (!primary) throw new Error("primary receipt publisher unavailable during trusted-head recovery");
    const reference = primary.bundle;
    const referenceDigest = reference ? peerAuditPublicationDigest(reference) : null;
    for (const result of successes) {
      const candidate = result.bundle;
      if (candidate && candidate.receipt.statement.publisher_id !== result.member.id)
        throw new Error("receipt operator identity mismatch during quorum read");
      const candidateDigest = candidate ? peerAuditPublicationDigest(candidate) : null;
      if (candidateDigest !== referenceDigest ||
          candidate?.checkpoint.statement.tree_size !== reference?.checkpoint.statement.tree_size ||
          candidate?.checkpoint.statement.merkle_root !== reference?.checkpoint.statement.merkle_root)
        throw new Error("split-view detected across independent receipt operators");
    }
    return reference;
  }
}
