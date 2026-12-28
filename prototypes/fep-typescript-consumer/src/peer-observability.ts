import type { PeerMetrics, PeerReliability, PeerReliabilityStore } from "./peer-reliability.js";

export type PeerHealth = "healthy" | "degraded" | "silent";
export interface PeerGovernanceThresholds {
  silentAfterMs?: number;
  pendingWarning?: number;
  deadWarning?: number;
  failureWindowMs?: number;
}
export interface PeerHealthReport {
  peerId: string; health: PeerHealth; reasons: string[]; metrics: PeerMetrics;
  lastActivityAt: number | null; observedAt: number;
}
export interface PeerGovernanceSummary {
  peers: number; healthy: number; degraded: number; silent: number;
  pending: number; inFlight: number; delivered: number; dead: number; attempts: number;
}
export interface PeerIncident {
  id: number; peerId: string; from: PeerHealth | null; to: PeerHealth;
  reasons: string[]; openedAt: number; resolvedAt: number | null;
}

export class PeerGovernance {
  private readonly now: () => number;\n  private readonly reliability?: PeerReliability;
  private readonly thresholds: Required<PeerGovernanceThresholds>;
  constructor(readonly store: PeerReliabilityStore, options: { now?: () => number; thresholds?: PeerGovernanceThresholds; reliability?: PeerReliability } = {}) {
    this.now = options.now ?? Date.now;\n    this.reliability = options.reliability;
    this.thresholds = { silentAfterMs: options.thresholds?.silentAfterMs ?? 15 * 60_000,
      pendingWarning: options.thresholds?.pendingWarning ?? 25, deadWarning: options.thresholds?.deadWarning ?? 1,
      failureWindowMs: options.thresholds?.failureWindowMs ?? 5 * 60_000 };
    for (const n of Object.values(this.thresholds)) if (!Number.isFinite(n) || n < 0) throw new RangeError("governance thresholds must be non-negative finite numbers");
    this.store.db.exec(`
      CREATE TABLE IF NOT EXISTS fep_peer_incidents(
        id INTEGER PRIMARY KEY AUTOINCREMENT, peer_id TEXT NOT NULL, from_health TEXT,
        to_health TEXT NOT NULL, reasons_json TEXT NOT NULL, opened_at INTEGER NOT NULL,
        resolved_at INTEGER);
      CREATE INDEX IF NOT EXISTS fep_peer_incidents_open ON fep_peer_incidents(peer_id,resolved_at);
    `);
  }
  inspectPeer(peerId: string): PeerHealthReport {
    const observedAt = this.now(), stored = this.store.metrics(peerId);\n    const metrics: PeerMetrics = this.reliability ? this.reliability.metrics(peerId) : { ...stored, circuitState: "closed", circuitFailures: 0, circuitOpenedUntil: null };
    const latest = this.store.audit(peerId, 1)[0]?.occurredAt ?? null;
    const reasons: string[] = [];
    if (latest === null || observedAt - latest > this.thresholds.silentAfterMs) reasons.push("no_recent_activity");
    if (metrics.pending >= this.thresholds.pendingWarning) reasons.push("pending_backlog");
    if (metrics.dead >= this.thresholds.deadWarning && this.thresholds.deadWarning > 0) reasons.push("dead_letters_present");
    if (metrics.lastFailureAt !== null && observedAt - metrics.lastFailureAt <= this.thresholds.failureWindowMs) reasons.push("recent_delivery_failure");
    if (metrics.circuitState === "open") reasons.push("circuit_open");
    const health: PeerHealth = reasons.includes("no_recent_activity") ? "silent" : reasons.length ? "degraded" : "healthy";
    return { peerId, health, reasons, metrics, lastActivityAt: latest, observedAt };
  }
  inspectAll(): PeerHealthReport[] { return this.store.peerIds().map(id => this.inspectPeer(id)); }
  summary(): PeerGovernanceSummary {
    const reports = this.inspectAll(), totals = this.store.aggregateMetrics();
    return { peers: reports.length, healthy: reports.filter(x => x.health === "healthy").length,
      degraded: reports.filter(x => x.health === "degraded").length, silent: reports.filter(x => x.health === "silent").length,
      pending: totals.pending, inFlight: totals.inFlight, delivered: totals.delivered, dead: totals.dead, attempts: totals.attempts };
  }
  evaluate(): PeerIncident[] {
    const created: PeerIncident[] = [];
    for (const report of this.inspectAll()) {
      const current = this.store.db.prepare("SELECT * FROM fep_peer_incidents WHERE peer_id=? AND resolved_at IS NULL ORDER BY id DESC LIMIT 1").get(report.peerId) as any;
      const previous = current ? String(current.to_health) as PeerHealth : null;
      if (previous === report.health) continue;
      if (current) this.store.db.prepare("UPDATE fep_peer_incidents SET resolved_at=? WHERE id=?").run(report.observedAt, Number(current.id));
      if (report.health === "healthy") continue;
      const result = this.store.db.prepare("INSERT INTO fep_peer_incidents(peer_id,from_health,to_health,reasons_json,opened_at) VALUES(?,?,?,?,?)")
        .run(report.peerId, previous, report.health, JSON.stringify(report.reasons), report.observedAt);
      created.push({ id: Number(result.lastInsertRowid), peerId: report.peerId, from: previous, to: report.health,
        reasons: report.reasons, openedAt: report.observedAt, resolvedAt: null });
      this.store.recordAudit(report.peerId, null, "health_incident_opened", { from: previous, to: report.health, reasons: report.reasons }, report.observedAt);
    }
    return created;
  }
  incidents(peerId?: string, includeResolved = true): PeerIncident[] {
    const where = peerId ? "peer_id=?" : "1=1";
    const rows = (this.store.db.prepare("SELECT * FROM fep_peer_incidents WHERE " + where +
      (includeResolved ? "" : " AND resolved_at IS NULL") + " ORDER BY id DESC").all(...(peerId ? [peerId] : [])) as any[]);
    return rows.map(r => ({ id: Number(r.id), peerId: String(r.peer_id), from: r.from_health === null ? null : r.from_health as PeerHealth,
      to: r.to_health as PeerHealth, reasons: JSON.parse(String(r.reasons_json)), openedAt: Number(r.opened_at),
      resolvedAt: r.resolved_at === null ? null : Number(r.resolved_at) }));
  }
  deadLetters(peerId?: string) { return this.store.deadLetters(peerId); }
  retryDeadLetter(peerId: string, messageId: string) { return this.store.retryDeadLetter(peerId, messageId, this.now()); }
  audit(peerId?: string, limit = 100) { return this.store.audit(peerId, limit); }
}
