import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { DatabaseSync } from "node:sqlite";

export type PeerGovernanceRole = "operator" | "administrator";
export interface PeerGovernancePrincipal {
  operatorId: string;
  role: PeerGovernanceRole;
  tokenId: string;
  expiresAt: number;
}
export interface PeerGovernanceCredential {
  operatorId: string;
  role: PeerGovernanceRole;
  token: string;
}
export interface PeerGovernanceSecurityOptions {
  /** Shared durable database. Omit only for isolated in-memory use and tests. */
  database?: DatabaseSync;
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
  /** Lifetime for bootstrapped and rotated credentials. Defaults to 90 days. */
  credentialTtlMs?: number;
}
export interface RateLimitDecision { allowed: boolean; retryAfterSeconds: number; remaining: number; }
export interface CredentialMutation {
  operatorId: string;
  role: PeerGovernanceRole;
  tokenId: string;
  expiresAt: number;
}
interface StoredCredential extends CredentialMutation { digest: Buffer; }

const DEFAULT_CREDENTIAL_TTL_MS = 90 * 24 * 60 * 60 * 1000;
const MAX_CREDENTIAL_TTL_MS = 2 * 365 * 24 * 60 * 60 * 1000;

/** SQLite-backed RBAC and credential lifecycle. Raw bearer secrets are never persisted. */
export class PeerGovernanceSecurity {
  private readonly db: DatabaseSync;
  private readonly now: () => number;
  private readonly windowMs: number;
  private readonly maxRequests: number;
  private readonly maxBuckets: number;
  private readonly maxCredentials: number;
  private readonly credentialTtlMs: number;
  private readonly buckets = new Map<string, { startedAt: number; count: number }>();

  constructor(options: PeerGovernanceSecurityOptions) {
    this.db = options.database ?? new DatabaseSync(":memory:");
    this.now = options.now ?? Date.now;
    this.windowMs = options.windowMs ?? 60_000;
    this.maxRequests = options.maxRequests ?? 60;
    this.maxBuckets = options.maxBuckets ?? 10_000;
    this.maxCredentials = options.maxCredentials ?? 1_000;
    this.credentialTtlMs = options.credentialTtlMs ?? DEFAULT_CREDENTIAL_TTL_MS;
    if (!Number.isInteger(this.windowMs) || this.windowMs < 1_000 || !Number.isInteger(this.maxRequests) || this.maxRequests < 1 ||
        !Number.isInteger(this.maxBuckets) || this.maxBuckets < 1 || !Number.isInteger(this.maxCredentials) ||
        this.maxCredentials < 1 || this.maxCredentials > 10_000 || !Number.isSafeInteger(this.credentialTtlMs) ||
        this.credentialTtlMs < 60_000 || this.credentialTtlMs > MAX_CREDENTIAL_TTL_MS) {
      throw new RangeError("invalid governance security limits");
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS fep_peer_credentials(
        token_id TEXT PRIMARY KEY,
        operator_id TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('operator','administrator')),
        token_digest TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER
      );
      CREATE INDEX IF NOT EXISTS fep_peer_credentials_active
        ON fep_peer_credentials(operator_id, role, expires_at) WHERE revoked_at IS NULL;
      CREATE TABLE IF NOT EXISTS fep_peer_security_meta(
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);

    const initialized = this.db.prepare("SELECT value FROM fep_peer_security_meta WHERE key='credentials_initialized'").get() as {value:string}|undefined;
    if (!initialized) {
      const initial = [...(options.credentials ?? [])];
      if (options.operatorToken) initial.push({ operatorId: options.operatorId ?? "local-operator", role: "operator", token: options.operatorToken });
      if (options.adminToken) initial.push({ operatorId: options.adminId ?? "local-administrator", role: "administrator", token: options.adminToken });
      if (!initial.length) throw new RangeError("at least one governance credential is required for first-time bootstrap");
      this.transaction(() => {
        for (const credential of initial) this.insertCredential(credential, this.now() + this.credentialTtlMs);
        this.db.prepare("INSERT INTO fep_peer_security_meta(key,value) VALUES('credentials_initialized','1')").run();
      });
    }
    const active = this.db.prepare("SELECT COUNT(*) AS count FROM fep_peer_credentials WHERE revoked_at IS NULL AND expires_at>?").get(this.now()) as {count:number};
    if (Number(active.count) === 0) {
      throw new Error("no active governance credentials; perform offline credential recovery before starting the service");
    }
  }

  private transaction<T>(work: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  private validateCredential(c: PeerGovernanceCredential): void {
    if (!/^[A-Za-z0-9._:@-]{1,128}$/.test(c.operatorId) || !["operator", "administrator"].includes(c.role) ||
        typeof c.token !== "string" || Buffer.byteLength(c.token, "utf8") < 32) {
      throw new RangeError("invalid governance credential");
    }
    const digest = createHash("sha256").update(c.token, "utf8").digest("hex");
    const duplicate = this.db.prepare("SELECT token_id FROM fep_peer_credentials WHERE token_digest=?").get(digest);
    if (duplicate) throw new Error("duplicate governance token");
    const roles = this.db.prepare("SELECT DISTINCT role FROM fep_peer_credentials WHERE operator_id=?").all(c.operatorId) as Array<{role:string}>;
    if (roles.some(x => x.role !== c.role)) throw new Error("operator identity cannot have multiple roles");
  }

  private insertCredential(c: PeerGovernanceCredential, expiresAt: number): CredentialMutation {
    const active = this.db.prepare("SELECT COUNT(*) AS count FROM fep_peer_credentials WHERE revoked_at IS NULL AND expires_at>?").get(this.now()) as {count:number};
    if (Number(active.count) >= this.maxCredentials) throw new RangeError("governance credential capacity reached");
    this.validateCredential(c);
    const tokenId = randomBytes(12).toString("hex");
    const createdAt = this.now();
    const digest = createHash("sha256").update(c.token, "utf8").digest("hex");
    this.db.prepare(`INSERT INTO fep_peer_credentials(token_id,operator_id,role,token_digest,created_at,expires_at,revoked_at)
      VALUES(?,?,?,?,?,?,NULL)`).run(tokenId, c.operatorId, c.role, digest, createdAt, expiresAt);
    return { operatorId: c.operatorId, role: c.role, tokenId, expiresAt };
  }

  authenticate(token: string): PeerGovernancePrincipal | null {
    if (typeof token !== "string" || !token) return null;
    const digest = createHash("sha256").update(token, "utf8").digest();
    const rows = this.db.prepare(`SELECT token_id,operator_id,role,token_digest,expires_at FROM fep_peer_credentials
      WHERE revoked_at IS NULL AND expires_at>?`).all(this.now()) as Array<{
        token_id:string;operator_id:string;role:PeerGovernanceRole;token_digest:string;expires_at:number
      }>;
    for (const c of rows) {
      const expected = Buffer.from(c.token_digest, "hex");
      if (expected.length === digest.length && timingSafeEqual(expected, digest)) {
        return { operatorId: c.operator_id, role: c.role, tokenId: c.token_id, expiresAt: Number(c.expires_at) };
      }
    }
    return null;
  }

  rotate(actor: PeerGovernancePrincipal, targetOperatorId: string, onChange?: (mutation: CredentialMutation) => void):
    { operatorId: string; token: string; tokenId: string; expiresAt: number } {
    if (actor.role !== "administrator") throw Object.assign(new Error("forbidden"), { status: 403 });
    if (!/^[A-Za-z0-9._:@-]{1,128}$/.test(targetOperatorId)) throw new TypeError("invalid_operator_id");
    const token = randomBytes(32).toString("base64url");
    const expiresAt = this.now() + this.credentialTtlMs;
    const mutation = this.transaction(() => {
      const active = this.db.prepare(`SELECT DISTINCT role FROM fep_peer_credentials
        WHERE operator_id=? AND revoked_at IS NULL AND expires_at>?`).all(targetOperatorId, this.now()) as Array<{role:PeerGovernanceRole}>;
      if (!active.length) throw Object.assign(new Error("operator_not_found"), { status: 404 });
      if (active.length !== 1) throw new Error("credential_role_invariant_violation");
      this.db.prepare("UPDATE fep_peer_credentials SET revoked_at=? WHERE operator_id=? AND revoked_at IS NULL")
        .run(this.now(), targetOperatorId);
      const created = this.insertCredential({ operatorId: targetOperatorId, role: active[0].role, token }, expiresAt);
      onChange?.(created);
      return created;
    });
    return { operatorId: mutation.operatorId, token, tokenId: mutation.tokenId, expiresAt: mutation.expiresAt };
  }

  revoke(actor: PeerGovernancePrincipal, targetOperatorId: string, onChange?: (mutation: {operatorId:string;revokedCount:number;revokedAt:number}) => void):
    { operatorId: string; revokedCount: number; revokedAt: number } {
    if (actor.role !== "administrator") throw Object.assign(new Error("forbidden"), { status: 403 });
    if (!/^[A-Za-z0-9._:@-]{1,128}$/.test(targetOperatorId)) throw new TypeError("invalid_operator_id");
    const result = this.transaction(() => {
      const now = this.now();
      const roles = this.db.prepare("SELECT DISTINCT role FROM fep_peer_credentials WHERE operator_id=?").all(targetOperatorId) as Array<{role:string}>;
      if (!roles.length) throw Object.assign(new Error("operator_not_found"), { status: 404 });
      const activeAdmins = this.db.prepare(`SELECT COUNT(DISTINCT operator_id) AS count FROM fep_peer_credentials
        WHERE role='administrator' AND revoked_at IS NULL AND expires_at>?`).get(now) as {count:number};
      const targetIsActiveAdmin = roles.some(x => x.role === "administrator") &&
        Boolean(this.db.prepare(`SELECT 1 FROM fep_peer_credentials WHERE operator_id=? AND role='administrator'
          AND revoked_at IS NULL AND expires_at>? LIMIT 1`).get(targetOperatorId, now));
      if (targetIsActiveAdmin && Number(activeAdmins.count) <= 1) {
        throw Object.assign(new Error("last_active_administrator"), { status: 409 });
      }
      const update = this.db.prepare("UPDATE fep_peer_credentials SET revoked_at=? WHERE operator_id=? AND revoked_at IS NULL")
        .run(now, targetOperatorId);
      const mutation = { operatorId: targetOperatorId, revokedCount: Number(update.changes), revokedAt: now };
      if (mutation.revokedCount === 0) throw Object.assign(new Error("operator_has_no_active_credentials"), { status: 409 });
      onChange?.(mutation);
      return mutation;
    });
    return result;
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
