import { createServer, type Server } from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { request as httpsRequest, type RequestOptions } from "node:https";
import type { TLSSocket } from "node:tls";
import { createPrivateKey } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import {
  peerAuditPublicationDigest, serializePeerAuditExternalReceiptStatement,
  signPeerAuditExternalReceipt,
  type PeerAuditExternalPublisher, type PeerAuditExternalReceipt,
  type PeerAuditPublicationPayload, type PeerAuditPublishedBundle
} from "./peer-audit-transparency.js";
import { verifySignedMerkleCheckpoint } from "./merkle-checkpoint.js";
import { verifyMerkleConsistencyProof, verifyMerkleInclusionProof } from "./merkle-transparency.js";
import type { SqliteSyncStore } from "./sqlite-store.js";

const MAX_BODY = 8 * 1024 * 1024;
const ID = /^[A-Za-z0-9._:-]{1,128}$/;
const HEX = /^[a-f0-9]{64}$/;

export interface PeerAuditHttpPublisherOptions {
  baseUrl: string;
  publisherId: string;
  bearerToken: string;
  ca: string;
  cert: string;
  key: string;
  timeoutMs?: number;
  maxAttempts?: number;
  retryBaseMs?: number;
  retryMaxMs?: number;
}
export interface PeerAuditReceiptServerOptions {
  publisherId: string;
  bearerToken: string;
  tls: { key: string; cert: string; ca: string };
  allowedClientFingerprints: string[];
  receiptPrivateKeyPem: string;
  witnessStore: Pick<SqliteSyncStore, "getPolicyWitnessSet">;
  database: string | DatabaseSync;
  now?: () => Date;
  maxBodyBytes?: number;
}
function json(res: ServerResponse, status: number, body: unknown): void {
  const bytes = Buffer.from(JSON.stringify(body));
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "content-length": bytes.length,
    "cache-control": "no-store", "x-content-type-options": "nosniff" });
  res.end(bytes);
}
function exactPayload(value: any): value is PeerAuditPublicationPayload {
  return !!value && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).sort().join(",") === "checkpoint,consistency_proof,inclusion_proofs,participant_id,schema" &&
    value.schema === "aster-peer-audit-merkle-publication-v1" && typeof value.participant_id === "string" &&
    ID.test(value.participant_id) && Array.isArray(value.inclusion_proofs) && value.inclusion_proofs.length > 0 &&
    value.checkpoint?.statement?.participant_id === value.participant_id;
}
function bodyOf(req: IncomingMessage, limit: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []; let size = 0, tooLarge = false;
    req.on("data", (chunk: Buffer) => {
      if (tooLarge) return;
      size += chunk.length;
      if (size > limit) { tooLarge = true; chunks.length = 0; return; }
      chunks.push(Buffer.from(chunk));
    });
    req.on("end", () => {
      if (tooLarge) reject(new Error("body_too_large"));
      else resolve(Buffer.concat(chunks));
    });
    req.on("aborted", () => reject(new Error("request_aborted")));
    req.on("error", reject);
  });
}
function verifyPayload(payload: PeerAuditPublicationPayload, witnessStore: Pick<SqliteSyncStore, "getPolicyWitnessSet">, now: Date): void {
  if (!exactPayload(payload)) throw new Error("invalid publication envelope");
  const cp = verifySignedMerkleCheckpoint(witnessStore, payload.checkpoint, now);
  if (!cp.valid || cp.participantId !== payload.participant_id) throw new Error("witness quorum or checkpoint validation failed");
  if (payload.inclusion_proofs.length !== cp.treeSize) throw new Error("inclusion proof set is incomplete");
  const seen = new Set<number>(), seenAuditSequences = new Set<number>();
  const sequenceByLeaf: Array<{ index: number; auditSequence: number }> = [];
  for (const item of payload.inclusion_proofs) {
    const p = item?.proof, index = p?.leaf_index, auditSequence = item?.audit_sequence;
    if (!Number.isSafeInteger(index) || index < 0 || index >= cp.treeSize || seen.has(index) ||
        !Number.isSafeInteger(auditSequence) || auditSequence < 1 || seenAuditSequences.has(auditSequence) ||
        p.tree_size !== cp.treeSize || !HEX.test(p.leaf_hash) || !verifyMerkleInclusionProof(p, cp.merkleRoot))
      throw new Error("invalid or duplicate inclusion proof");
    seen.add(index);
    seenAuditSequences.add(auditSequence);
    sequenceByLeaf.push({ index, auditSequence });
  }
  if (seen.size !== cp.treeSize) throw new Error("inclusion proof coverage incomplete");
  sequenceByLeaf.sort((a, b) => a.index - b.index);
  for (let i = 1; i < sequenceByLeaf.length; i++) {
    if (sequenceByLeaf[i].auditSequence <= sequenceByLeaf[i - 1].auditSequence)
      throw new Error("audit sequence mapping must increase with Merkle leaf index");
  }
}
export function createPeerAuditReceiptServer(options: PeerAuditReceiptServerOptions): Server {
  if (!ID.test(options.publisherId) || options.bearerToken.length < 32 || !options.allowedClientFingerprints.length)
    throw new TypeError("receipt server identity, token or mTLS allowlist is invalid");
  const key = createPrivateKey(options.receiptPrivateKeyPem);
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("receipt signing key must be Ed25519");
  const db = typeof options.database === "string" ? new DatabaseSync(options.database) : options.database;
  db.exec(`
    PRAGMA journal_mode=WAL;
    PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS peer_audit_receipts(
      participant_id TEXT NOT NULL, tree_size INTEGER NOT NULL, publication_sha256 TEXT NOT NULL,
      payload_json TEXT NOT NULL, receipt_json TEXT NOT NULL, created_at TEXT NOT NULL,
      PRIMARY KEY(participant_id, tree_size), UNIQUE(participant_id, publication_sha256));
    CREATE TABLE IF NOT EXISTS peer_audit_security_events(
      id INTEGER PRIMARY KEY AUTOINCREMENT, event_type TEXT NOT NULL, participant_id TEXT NOT NULL,
      tree_size INTEGER NOT NULL, observed_digest TEXT NOT NULL, stored_digest TEXT,
      occurred_at TEXT NOT NULL, detail TEXT NOT NULL);
  `);
  const now = options.now ?? (() => new Date());
  const alert = (eventType: string, participantId: string, treeSize: number, observedDigest: string,
    storedDigest: string | null, detail: string) => {
    db.prepare("INSERT INTO peer_audit_security_events(event_type,participant_id,tree_size,observed_digest,stored_digest,occurred_at,detail) VALUES(?,?,?,?,?,?,?)")
      .run(eventType, participantId, treeSize, observedDigest, storedDigest, now().toISOString(), detail);
  };
  const limit = options.maxBodyBytes ?? MAX_BODY;
  if (!Number.isSafeInteger(limit) || limit < 1024 || limit > 32 * 1024 * 1024) throw new RangeError("invalid receipt body limit");
  const server = createServer({ ...options.tls, requestCert: true, rejectUnauthorized: true }, async (req, res) => {
    try {
      const tlsSocket = req.socket as TLSSocket;
      const cert = tlsSocket.getPeerCertificate();
      const fingerprint = cert?.fingerprint256?.replaceAll(":", "").toLowerCase();
      if (!tlsSocket.authorized || !fingerprint ||
          !options.allowedClientFingerprints.some(v => v.replaceAll(":", "").toLowerCase() === fingerprint)) {
        json(res, 401, { error: "client_certificate_required" }); return;
      }
      if (req.headers.authorization !== "Bearer " + options.bearerToken) { json(res, 401, { error: "unauthorized" }); return; }
      const path = req.url ?? "";
      if (req.method === "GET" && path === "/healthz") {
        const integrity = db.prepare("PRAGMA quick_check").all() as Array<{ quick_check: string }>;
        const count = db.prepare("SELECT COUNT(*) AS count FROM peer_audit_receipts").get() as { count: number };
        const healthy = integrity.length === 1 && integrity[0].quick_check === "ok";
        json(res, healthy ? 200 : 503, { status: healthy ? "ok" : "degraded",
          publisher_id: options.publisherId, durable_receipts: Number(count.count) });
        return;
      }
      if (req.method === "GET" && path === "/v1/monitor") {
        const receipts = db.prepare("SELECT COUNT(*) AS count FROM peer_audit_receipts").get() as { count: number };
        const participants = db.prepare("SELECT COUNT(DISTINCT participant_id) AS count FROM peer_audit_receipts").get() as { count: number };
        const alerts = db.prepare("SELECT COUNT(*) AS count FROM peer_audit_security_events").get() as { count: number };
        const integrity = db.prepare("PRAGMA quick_check").all() as Array<{ quick_check: string }>;
        json(res, 200, { publisher_id: options.publisherId, status: integrity[0]?.quick_check === "ok" ? "ok" : "degraded",
          durable_receipts: Number(receipts.count), participants: Number(participants.count),
          security_alerts: Number(alerts.count), sqlite_integrity: integrity[0]?.quick_check ?? "unknown" });
        return;
      }
      if (req.method === "GET" && path.startsWith("/v1/alerts")) {
        const url = new URL(path, "https://receipt.invalid");
        const limitValue = url.searchParams.get("limit") ?? "100";
        if (!/^(?:[1-9]\d{0,2}|1000)$/.test(limitValue)) { json(res, 400, { error: "invalid_alert_limit" }); return; }
        const rows = db.prepare("SELECT id,event_type,participant_id,tree_size,observed_digest,stored_digest,occurred_at,detail FROM peer_audit_security_events ORDER BY id DESC LIMIT ?")
          .all(Number(limitValue));
        json(res, 200, { alerts: rows }); return;
      }
      const latestMatch = /^\/v1\/participants\/([^/]+)\/latest$/.exec(path);
      if (req.method === "GET" && latestMatch) {
        const participant = decodeURIComponent(latestMatch[1]);
        if (!ID.test(participant)) { json(res, 400, { error: "invalid_participant" }); return; }
        const row = db.prepare("SELECT payload_json,receipt_json FROM peer_audit_receipts WHERE participant_id=? ORDER BY tree_size DESC LIMIT 1").get(participant) as any;
        if (!row) { json(res, 200, { publication: null }); return; }
        json(res, 200, { publication: { ...JSON.parse(row.payload_json), receipt: JSON.parse(row.receipt_json) } }); return;
      }
      if (req.method === "POST" && path === "/v1/publications") {
        if (!/^application\/json(?:;|$)/i.test(req.headers["content-type"] ?? "")) { json(res, 415, { error: "application_json_required" }); return; }
        const raw = await bodyOf(req, limit); let payload: PeerAuditPublicationPayload;
        try { payload = JSON.parse(raw.toString("utf8")); } catch { json(res, 400, { error: "invalid_json" }); return; }
        verifyPayload(payload, options.witnessStore, now());
        const cp = payload.checkpoint.statement, digest = peerAuditPublicationDigest(payload);
        const previous = db.prepare("SELECT tree_size,payload_json FROM peer_audit_receipts WHERE participant_id=? ORDER BY tree_size DESC LIMIT 1")
          .get(payload.participant_id) as any;
        if (previous) {
          const priorPayload = JSON.parse(previous.payload_json) as PeerAuditPublicationPayload;
          const priorSize = priorPayload.checkpoint.statement.tree_size;
          if (cp.tree_size < priorSize) {
            alert("stale_replay", payload.participant_id, cp.tree_size, digest,
              peerAuditPublicationDigest(priorPayload), "publication tree size is behind the stored trusted head");
            json(res, 409, { error: "stale_or_replayed_publication" }); return;
          }
          if (cp.tree_size === priorSize) {
            if (peerAuditPublicationDigest(priorPayload) !== digest) {
              alert("split_view", payload.participant_id, cp.tree_size, digest,
                peerAuditPublicationDigest(priorPayload), "different publication digest observed at an already stored tree size");
              json(res, 409, { error: "split_view_same_tree_size" }); return;
            }
            const stored = db.prepare("SELECT receipt_json FROM peer_audit_receipts WHERE participant_id=? AND tree_size=?").get(payload.participant_id, cp.tree_size) as any;
            json(res, 200, { receipt: JSON.parse(stored.receipt_json), idempotent: true }); return;
          }
          const proof = payload.consistency_proof;
          if (!proof || proof.old_tree_size !== priorSize || proof.new_tree_size !== cp.tree_size ||
              !verifyMerkleConsistencyProof(proof, priorPayload.checkpoint.statement.merkle_root, cp.merkle_root)) {
            alert("invalid_extension", payload.participant_id, cp.tree_size, digest,
              peerAuditPublicationDigest(priorPayload), "append-only consistency proof missing or invalid");
            json(res, 409, { error: "consistency_proof_required_or_invalid" }); return;
          }
        } else if (payload.consistency_proof !== null) { json(res, 409, { error: "genesis_must_not_have_consistency_proof" }); return; }
        const statement = { schema: "aster-peer-audit-external-receipt-v1" as const, publisher_id: options.publisherId,
          participant_id: payload.participant_id, publication_sha256: digest, tree_size: cp.tree_size,
          merkle_root: cp.merkle_root, issued_at: now().toISOString() };
        const receipt = signPeerAuditExternalReceipt(statement, key);
        db.prepare("INSERT INTO peer_audit_receipts(participant_id,tree_size,publication_sha256,payload_json,receipt_json,created_at) VALUES(?,?,?,?,?,?)")
          .run(payload.participant_id, cp.tree_size, digest, JSON.stringify(payload), JSON.stringify(receipt), statement.issued_at);
        json(res, 201, { receipt, idempotent: false }); return;
      }
      json(res, 404, { error: "not_found" });
    } catch (error) {
      if (!res.headersSent) json(res, error instanceof Error && error.message === "body_too_large" ? 413 : 400,
        { error: "publication_rejected" });
    }
  });
  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 100;
  return server;
}

export class HttpPeerAuditExternalPublisher implements PeerAuditExternalPublisher {
  private readonly options: Required<Omit<PeerAuditHttpPublisherOptions, "ca" | "cert" | "key">> &
    Pick<PeerAuditHttpPublisherOptions, "ca" | "cert" | "key">;
  constructor(options: PeerAuditHttpPublisherOptions) {
    const url = new URL(options.baseUrl);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash)
      throw new TypeError("receipt publisher must use a clean HTTPS base URL");
    if (!ID.test(options.publisherId) || options.bearerToken.length < 32) throw new TypeError("invalid publisher identity or token");
    this.options = { ...options, baseUrl: url.toString().replace(/\/$/, ""), timeoutMs: options.timeoutMs ?? 5000,
      maxAttempts: options.maxAttempts ?? 3, retryBaseMs: options.retryBaseMs ?? 150, retryMaxMs: options.retryMaxMs ?? 1500 };
    if (![this.options.timeoutMs, this.options.maxAttempts, this.options.retryBaseMs, this.options.retryMaxMs].every(Number.isSafeInteger) ||
        this.options.timeoutMs < 100 || this.options.maxAttempts < 1 || this.options.maxAttempts > 6 ||
        this.options.retryBaseMs < 0 || this.options.retryMaxMs < this.options.retryBaseMs)
      throw new RangeError("invalid HTTP publisher retry/timeout configuration");
  }
  private async call(method: "GET" | "POST", path: string, body?: unknown): Promise<any> {
    let last: unknown;
    for (let attempt = 0; attempt < this.options.maxAttempts; attempt++) {
      try {
        return await new Promise((resolve, reject) => {
          const data = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
          const requestOptions: RequestOptions = { method, headers: {
            authorization: "Bearer " + this.options.bearerToken, accept: "application/json",
            ...(data ? { "content-type": "application/json", "content-length": String(data.length) } : {})
          }, ca: this.options.ca, cert: this.options.cert, key: this.options.key,
          rejectUnauthorized: true, timeout: this.options.timeoutMs };
          const req = httpsRequest(new URL(path, this.options.baseUrl), requestOptions, response => {
            const chunks: Buffer[] = []; let size = 0;
            response.on("data", chunk => { size += chunk.length; if (size > MAX_BODY) { req.destroy(new Error("response_too_large")); return; } chunks.push(Buffer.from(chunk)); });
            response.on("end", () => {
              let parsed: any; try { parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { reject(new Error("invalid publisher JSON")); return; }
              if ((response.statusCode ?? 500) >= 500) { reject(new Error("publisher server error")); return; }
              if ((response.statusCode ?? 500) < 200 || (response.statusCode ?? 500) >= 300) {
                const error = new Error("publisher rejected request: " + String(parsed?.error ?? response.statusCode));
                (error as any).permanent = true; reject(error); return;
              }
              resolve(parsed);
            });
          });
          req.on("timeout", () => req.destroy(new Error("publisher request timed out")));
          req.on("error", reject);
          if (data) req.write(data);
          req.end();
        });
      } catch (error) {
        last = error;
        if ((error as any)?.permanent || attempt + 1 >= this.options.maxAttempts) throw error;
        const delay = Math.min(this.options.retryMaxMs, this.options.retryBaseMs * 2 ** attempt);
        await new Promise(resolve => setTimeout(resolve, delay));
      }
    }
    throw last instanceof Error ? last : new Error("publisher request failed");
  }
  async publish(payload: PeerAuditPublicationPayload): Promise<PeerAuditExternalReceipt> {
    const result = await this.call("POST", "/v1/publications", payload);
    const receipt = result?.receipt;
    if (!receipt?.statement || receipt.statement.publisher_id !== this.options.publisherId ||
        receipt.statement.participant_id !== payload.participant_id ||
        receipt.statement.publication_sha256 !== peerAuditPublicationDigest(payload) ||
        receipt.statement.tree_size !== payload.checkpoint.statement.tree_size ||
        receipt.statement.merkle_root !== payload.checkpoint.statement.merkle_root ||
        typeof receipt.signature !== "string" || !/^[A-Za-z0-9_-]+$/.test(receipt.signature))
      throw new Error("publisher returned a malformed or mismatched receipt");
    serializePeerAuditExternalReceiptStatement(receipt.statement);
    return receipt as PeerAuditExternalReceipt;
  }
  async fetchLatest(participantId: string): Promise<PeerAuditPublishedBundle | null> {
    if (!ID.test(participantId)) throw new TypeError("invalid participant ID");
    const result = await this.call("GET", "/v1/participants/" + encodeURIComponent(participantId) + "/latest");
    if (result?.publication === null) return null;
    const value = result?.publication;
    if (!value || value.participant_id !== participantId || !value.receipt?.statement ||
        value.receipt.statement.publisher_id !== this.options.publisherId ||
        value.receipt.statement.participant_id !== participantId ||
        value.receipt.statement.publication_sha256 !== peerAuditPublicationDigest(value) ||
        value.receipt.statement.tree_size !== value.checkpoint?.statement?.tree_size ||
        value.receipt.statement.merkle_root !== value.checkpoint?.statement?.merkle_root ||
        typeof value.receipt.signature !== "string") throw new Error("publisher returned an invalid latest publication");
    serializePeerAuditExternalReceiptStatement(value.receipt.statement);
    return value as PeerAuditPublishedBundle;
  }
}
