import test from "node:test";
import assert from "node:assert/strict";
import { createDiagnosticsServer, listenDiagnosticsServer } from "./diagnostics-server.js";
import { SyncCoordinator } from "./coordinator.js";
import { SqliteSyncStore } from "./sqlite-store.js";

test("serves local health, participant and federation diagnostic endpoints", async () => {
  const store = new SqliteSyncStore();
  const coordinator = new SyncCoordinator(store);
  coordinator.register({
    id: "https://local-participant.example",
    client: {
      listChanges: async () => ({
        protocol: "aster-fep", protocol_version: "0.1", items: [],
        next_cursor: null, checkpoint: "cp"
      }),
      getRecord: async () => ({ record: null, etag: undefined, notModified: false })
    }
  });
  const server = createDiagnosticsServer(coordinator);
  const address = await listenDiagnosticsServer(server);
  const base = `http://${address.host}:${address.port}`;
  try {
    const monitor = await fetch(`${base}/monitor`);
    assert.equal(monitor.status, 200);
    assert.match(monitor.headers.get("content-type") ?? "", /text\/html/);
    const monitorHtml = await monitor.text();
    assert.match(monitorHtml, /Federation Monitor/);
    assert.match(monitorHtml, /auto-refresh every 30 seconds/);
    assert.match(monitorHtml, /Applied event timeline/);
    assert.match(monitorHtml, /\/events\?participantId=/);

    const health = await fetch(`${base}/healthz`);
    assert.equal(health.status, 200);
    assert.equal((await health.json() as { status: string }).status, "ok");

    const diagnostics = await fetch(`${base}/diagnostics`);
    assert.equal(diagnostics.status, 200);
    const report = await diagnostics.json() as { schema: string; summary: { registeredParticipants: number } };
    assert.equal(report.schema, "aster-fep-observability");
    assert.equal(report.summary.registeredParticipants, 1);

    const participants = await fetch(`${base}/participants`);
    assert.equal(participants.status, 200);
    assert.equal((await participants.json() as { participants: unknown[] }).participants.length, 1);

    const metrics = await fetch(`${base}/metrics`);
    assert.equal(metrics.status, 200);
    const metricReport = await metrics.json() as { schema: string; totals: { runs: number; averageDurationMs: number | null } };
    assert.equal(metricReport.schema, "aster-fep-sync-metrics");
    assert.equal(metricReport.totals.runs, 0);
    assert.equal(metricReport.totals.averageDurationMs, null);
    const invalidMetrics = await fetch(`${base}/metrics?since=not-a-date`);
    assert.equal(invalidMetrics.status, 400);

    const detail = await fetch(`${base}/participant?participantId=https%3A%2F%2Flocal-participant.example`);
    assert.equal(detail.status, 200);
    const detailBody = await detail.json() as { schema: string; participant: { participantId: string }; history: unknown[] };
    assert.equal(detailBody.schema, "aster-fep-participant-detail");
    assert.equal(detailBody.participant.participantId, "https://local-participant.example");
    assert.equal(detailBody.history.length, 0);
    const unknownDetail = await fetch(`${base}/participant?participantId=https%3A%2F%2Fmissing.example`);
    assert.equal(unknownDetail.status, 404);

    const missingEventsId = await fetch(`${base}/events`);
    assert.equal(missingEventsId.status, 400);
    const events = await fetch(`${base}/events?participantId=https%3A%2F%2Flocal-participant.example`);
    assert.equal(events.status, 200);
    const eventBody = await events.json() as { schema: string; events: unknown[] };
    assert.equal(eventBody.schema, "aster-fep-applied-event-history");
    assert.equal(eventBody.events.length, 0);

    const provenance = await fetch(`${base}/provenance?participantId=https%3A%2F%2Flocal-participant.example`);
    assert.equal(provenance.status, 200);
    const provenanceBody = await provenance.json() as { schema: string; verification: { checked: number; mismatches: number } };
    assert.equal(provenanceBody.schema, "aster-fep-provenance-verification");
    assert.equal(provenanceBody.verification.checked, 0);
    assert.equal(provenanceBody.verification.mismatches, 0);
    const missingProvenanceId = await fetch(`${base}/provenance`);
    assert.equal(missingProvenanceId.status, 400);
    const provenanceRun = await fetch(`${base}/provenance/run?participantId=https%3A%2F%2Flocal-participant.example`, { method: "POST" });
    assert.equal(provenanceRun.status, 201);
    const provenanceSnapshot = await provenanceRun.json() as { schema: string; id: number };
    assert.equal(provenanceSnapshot.schema, "aster-fep-provenance-snapshot");
    assert.equal(provenanceSnapshot.id, 1);
    const provenanceHistory = await fetch(`${base}/provenance/history?participantId=https%3A%2F%2Flocal-participant.example`);
    assert.equal(provenanceHistory.status, 200);
    const provenanceHistoryBody = await provenanceHistory.json() as { checks: unknown[] };
    assert.equal(provenanceHistoryBody.checks.length, 1);

    const audit = await fetch(`${base}/audit?participantId=https%3A%2F%2Flocal-participant.example`);
    assert.equal(audit.status, 200);
    const auditBody = await audit.json() as { schema: string; audit: { findings: string[]; journalEvents: number } };
    assert.equal(auditBody.schema, "aster-fep-integrity-audit");
    assert.equal(auditBody.audit.journalEvents, 0);
    assert.deepEqual(auditBody.audit.findings, []);
    const auditRun = await fetch(`${base}/audit/run?participantId=https%3A%2F%2Flocal-participant.example`, { method: "POST" });
    assert.equal(auditRun.status, 201);
    const snapshot = await auditRun.json() as { id: number; report: { findings: string[] } };
    assert.equal(snapshot.id, 1);
    assert.deepEqual(snapshot.report.findings, []);
    const auditHistory = await fetch(`${base}/audit/history?participantId=https%3A%2F%2Flocal-participant.example`);
    assert.equal(auditHistory.status, 200);
    const auditHistoryBody = await auditHistory.json() as { audits: unknown[] };
    assert.equal(auditHistoryBody.audits.length, 1);
    const auditDiff = await fetch(`${base}/audit/diff?participantId=https%3A%2F%2Flocal-participant.example`);
    assert.equal(auditDiff.status, 200);
    const auditDiffBody = await auditDiff.json() as { schema: string; diff: { status: string } };
    assert.equal(auditDiffBody.schema, "aster-fep-integrity-audit-diff");
    assert.equal(auditDiffBody.diff.status, "insufficient_history");
    const missingAuditId = await fetch(`${base}/audit`);
    assert.equal(missingAuditId.status, 400);

    const missingHistoryId = await fetch(`${base}/history`);
    assert.equal(missingHistoryId.status, 400);
    const history = await fetch(`${base}/history?participantId=https%3A%2F%2Flocal-participant.example`);
    assert.equal(history.status, 200);
    assert.equal((await history.json() as { runs: unknown[] }).runs.length, 0);

    const notFound = await fetch(`${base}/unknown`);
    assert.equal(notFound.status, 404);
    const method = await fetch(`${base}/diagnostics`, { method: "POST" });
    assert.equal(method.status, 405);
    assert.equal(method.headers.get("allow"), "GET");
  } finally {
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    store.close();
  }
});

test("rejects invalid diagnostic server ports", () => {
  const store = new SqliteSyncStore();
  const coordinator = new SyncCoordinator(store);
  assert.throws(() => createDiagnosticsServer(coordinator, { port: 70000 }), RangeError);
  store.close();
});
