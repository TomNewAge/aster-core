import { randomBytes, createHash, timingSafeEqual } from "node:crypto";

export type PeerGovernanceRole = "operator" | "administrator";
export interface PeerGovernancePrincipal {
  operatorId: string;
  role: PeerGovernanceRole;
  tokenId: string;
}
export interface PeerGovernanceCredential {
  operatorId: string;
  role: PeerGovernanceRole;
  token: string;
}
interface StoredCredential extends PeerGovernancePrincipal { digest: Buffer; active: boolean; }
export interface PeerGovernanceSecurityOptions {
  credentials?: PeerGovernanceCredential[];
  operatorToken?: string;
  operatorId?: string;
  adminToken?: string;
  adminId?: string;
  now?: () => number;
  windowMs?: number;
  maxRequests?: number;
  maxBuckets?: number;
  maxCredentials?: number;
}
export interface RateLimitDecision { allowed: boolean; retryAfterSeconds: number; remaining: number; }

/** Local, process-scoped RBAC and credential registry for the experimental console. */
export class PeerGovernanceSecurity {
  private readonly credentials = new Map<string, StoredCredential>();
  private readonly now: () => number;
  private readonly windowMs: number;
  private readonly maxRequests: number;
  private readonly maxBuckets: number;
  private readonly maxCredentials: number;
  private readonly buckets = new Map<string, { startedAt: number; count: number }>();
  constructor(options: PeerGovernanceSecurityOptions) {
    this.now = options.now ?? Date.now;
    this.windowMs = options.windowMs ?? 60_000;
    this.maxRequests = options.maxRequests ?? 60;
    this.maxBuckets = options.maxBuckets ?? 10_000;
    this.maxCredentials = options.maxCredentials ?? 1_000;
    if (!Number.isInteger(this.windowMs) || this.windowMs < 1_000 || !Number.isInteger(this.maxRequests) || this.maxRequests < 1 ||
        !Number.isInteger(this.maxBuckets) || this.maxBuckets < 1 || !Number.isInteger(this.maxCredentials) || this.maxCredentials < 1 || this.maxCredentials > 10_000) throw new RangeError("invalid governance security limits");
    const initial = [...(options.credentials ?? [])];
    if (options.operatorToken) initial.push({ operatorId: options.operatorId ?? "local-operator", role: "operator", token: options.operatorToken });
    if (options.adminToken) initial.push({ operatorId: options.adminId ?? "local-administrator", role: "administrator", token: options.adminToken });
    for (const c of initial) this.add(c);
    if (!this.credentials.size) throw new RangeError("at least one governance credential is required");
  }
  private add(c: PeerGovernanceCredential): StoredCredential {
    if (this.credentials.size >= this.maxCredentials) throw new RangeError("governance credential capacity reached");
    if (!/^[A-Za-z0-9._:@-]{1,128}$/.test(c.operatorId) || !["operator", "administrator"].includes(c.role) ||
        typeof c.token !== "string" || Buffer.byteLength(c.token, "utf8") < 32) throw new RangeError("invalid governance credential");
    const existing = [...this.credentials.values()].filter(x => x.operatorId === c.operatorId);
    if (existing.some(x => x.role !== c.role)) throw new Error("operator identity cannot have multiple roles");
    const digest = createHash("sha256").update(c.token, "utf8").digest();
    if ([...this.credentials.values()].some(x => timingSafeEqual(x.digest, digest))) throw new Error("duplicate governance token");
    const item: StoredCredential = { operatorId: c.operatorId, role: c.role, tokenId: randomBytes(12).toString("hex"), digest, active: true };
    this.credentials.set(item.tokenId, item);
    return item;
  }
  authenticate(token: string): PeerGovernancePrincipal | null {
    if (typeof token !== "string" || !token) return null;
    const digest = createHash("sha256").update(token, "utf8").digest();
    for (const c of this.credentials.values()) {
      if (!c.active) continue;
      if (timingSafeEqual(c.digest, digest)) return { operatorId: c.operatorId, role: c.role, tokenId: c.tokenId };
    }
    return null;
  }
  rotate(actor: PeerGovernancePrincipal, targetOperatorId: string): { operatorId: string; token: string } {
    if (actor.role !== "administrator") throw Object.assign(new Error("forbidden"), { status: 403 });
    if (!/^[A-Za-z0-9._:@-]{1,128}$/.test(targetOperatorId)) throw new TypeError("invalid_operator_id");
    const active = [...this.credentials.values()].filter(c => c.active && c.operatorId === targetOperatorId);
    if (!active.length) throw Object.assign(new Error("operator_not_found"), { status: 404 });
    const token = randomBytes(32).toString("base64url");
    const role = active.some(c => c.role === "administrator") ? "administrator" : "operator";
    for (const c of active) this.credentials.delete(c.tokenId);
    this.add({ operatorId: targetOperatorId, role, token });
    return { operatorId: targetOperatorId, token };
  }
  limit(key: string): RateLimitDecision {
    const now = this.now();
    let bucket = this.buckets.get(key);
    if (!bucket || now - bucket.startedAt >= this.windowMs) {
      if (this.buckets.size >= this.maxBuckets) {
        for (const [k, v] of this.buckets) if (now - v.startedAt >= this.windowMs) this.buckets.delete(k);
        if (this.buckets.size >= this.maxBuckets) return { allowed: false, retryAfterSeconds: Math.ceil(this.windowMs / 1000), remaining: 0 };
      }
      bucket = { startedAt: now, count: 0 }; this.buckets.set(key, bucket);
    }
    if (bucket.count >= this.maxRequests) return { allowed: false,
      retryAfterSeconds: Math.max(1, Math.ceil((this.windowMs - (now - bucket.startedAt)) / 1000)), remaining: 0 };
    bucket.count++;
    return { allowed: true, retryAfterSeconds: 0, remaining: this.maxRequests - bucket.count };
  }
}
