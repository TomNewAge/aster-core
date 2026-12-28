import { createServer, type Server } from "node:http";
import type { SyncCoordinator } from "./coordinator.js";

const MONITOR_HTML = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ASTER-CORE · Federation Monitor</title>\n<style>:root{color-scheme:dark;font-family:system-ui,sans-serif;background:#101719;color:#edf2ed}*{box-sizing:border-box}body{margin:0;padding:30px;max-width:1180px;margin-inline:auto}header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}h1{font-size:clamp(25px,4vw,38px);margin:5px 0}.sub,.muted{color:#9eaaa5}.eyebrow{color:#e5a15b;text-transform:uppercase;letter-spacing:.16em;font-size:11px;font-weight:700}button{background:#e5a15b;color:#17201d;border:0;border-radius:8px;padding:10px 15px;font-weight:700;cursor:pointer}.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:26px 0}.card,section{background:#192322;border:1px solid #2a3935;border-radius:12px;padding:17px}.metric{font-size:28px;font-weight:750;margin-top:8px}section{margin:14px 0}h2{font-size:16px;margin:0 0 14px}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:11px 8px;border-bottom:1px solid #2a3935;overflow-wrap:anywhere}th{color:#9eaaa5}.pill{display:inline-block;border-radius:20px;padding:4px 9px;font-size:11px;font-weight:700;text-transform:uppercase}.healthy{background:#183c2b;color:#8ce0a9}.degraded{background:#49381d;color:#f4c77c}.offline{background:#482323;color:#ff9b91}.unknown{background:#303a3a;color:#c3ceca}.error{color:#ff9b91}.foot{font-size:12px;color:#8e9b96;margin-top:22px}@media(max-width:760px){body{padding:18px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}table{font-size:12px}th,td{padding:9px 5px}}</style></head>\n<body><header><div><div class=\"eyebrow\">ASTER-CORE · FEP 0.1-alpha</div><h1>Federation Monitor</h1><div class=\"sub\">Local operational observability · read-only</div></div><button id=\"refresh\">Refresh data</button></header>\n<div id=\"updated\" class=\"muted\" style=\"margin-top:12px;font-size:12px\">Loading…</div><div class=\"grid\"><div class=\"card\"><div class=\"muted\">Registered participants</div><div class=\"metric\" id=\"registered\">—</div></div><div class=\"card\"><div class=\"muted\">Successful sync runs</div><div class=\"metric\" id=\"successes\">—</div></div><div class=\"card\"><div class=\"muted\">Failed sync runs</div><div class=\"metric\" id=\"errors\">—</div></div><div class=\"card\"><div class=\"muted\">Events processed</div><div class=\"metric\" id=\"events\">—</div></div></div>\n<section><h2>Participant health</h2><div id=\"participants\" class=\"muted\">Loading participant health…</div></section><section><h2>Synchronization metrics</h2><div id=\"metrics\" class=\"muted\">Loading historical metrics…</div></section><section id=\"detail\" hidden><h2>Participant detail</h2><div id=\"detailBody\" class=\"muted\"></div></section>\n<div class=\"foot\">Health classifications are derived from this monitor’s observations. They are not proof of global availability or a federation-wide SLA. This page is served by the loopback-only diagnostics API.</div>\n<script>const el=id=>document.getElementById(id);function cell(v){const td=document.createElement('td');td.textContent=String(v??'—');return td}function table(headers,rows){const t=document.createElement('table'),h=document.createElement('tr');headers.forEach(v=>{const th=document.createElement('th');th.textContent=v;h.append(th)});const a=document.createElement('thead');a.append(h);t.append(a);const b=document.createElement('tbody');rows.forEach(row=>{const tr=document.createElement('tr');row.forEach(v=>tr.append(cell(v)));b.append(tr)});t.append(b);return t}function date(v){if(!v)return 'Never';const d=new Date(v);return Number.isNaN(d.getTime())?v:d.toLocaleString()}async function refresh(){el('updated').textContent='Refreshing…';try{const [a,b]=await Promise.all([fetch('/diagnostics',{cache:'no-store'}),fetch('/metrics',{cache:'no-store'})]);if(!a.ok||!b.ok)throw new Error('Diagnostics API returned an error');const d=await a.json(),m=await b.json();el('registered').textContent=d.summary.registeredParticipants;el('successes').textContent=m.totals.successes;el('errors').textContent=m.totals.errors;el('events').textContent=m.totals.eventsProcessed;const rows=(d.participants||[]).map(p=>[p.participantId,p.status,date(p.lastSuccessAt),p.consecutiveFailures,p.nextRetryAt?date(p.nextRetryAt):'—']);const host=el('participants');host.replaceChildren();if(!rows.length)host.textContent='No participants registered.';else{const t=table(['Participant','Health','Last success','Failures','Next retry'],rows);const body=t.querySelector('tbody');(d.participants||[]).forEach((p,i)=>{const badge=document.createElement('span');badge.className='pill '+String(p.status||'unknown').toLowerCase();badge.textContent=p.status||'unknown';body.children[i].children[1].replaceChildren(badge);const link=document.createElement('a');link.href='/monitor?participantId='+encodeURIComponent(p.participantId);link.textContent=p.participantId;link.style.color='#e5a15b';body.children[i].children[0].replaceChildren(link)});host.append(t)}const mr=(m.participants||[]).map(p=>[p.participantId,p.runs,p.successes,p.errors,p.eventsProcessed,p.averageDurationMs===null?'—':p.averageDurationMs+' ms',date(p.lastSuccessAt)]);const mh=el('metrics');mh.replaceChildren();if(!mr.length)mh.textContent='No synchronization history recorded yet.';else mh.append(table(['Participant','Runs','Success','Errors','Events','Avg. duration','Last success'],mr));el('updated').textContent='Last updated '+new Date().toLocaleString()+' · auto-refresh every 30 seconds';el('updated').className='muted'}catch(e){el('updated').textContent='Unable to load monitor data: '+e.message;el('updated').className='error'}}el('refresh').addEventListener('click',refresh);refresh();const selected=new URLSearchParams(location.search).get('participantId');if(selected){fetch('/participant?participantId='+encodeURIComponent(selected),{cache:'no-store'}).then(async r=>{if(!r.ok)throw new Error('Participant detail unavailable');return r.json()}).then(d=>{const p=d.participant,h=d.history||[],m=d.metrics;const host=el('detailBody');host.replaceChildren();const summary=table(['Field','Value'],[['Participant',p.participantId],['Health',p.status],['Last attempt',date(p.lastAttemptAt)],['Last success',date(p.lastSuccessAt)],['Freshness age',p.freshnessAgeMs===null?'Unknown':Math.round(p.freshnessAgeMs/1000)+' s'],['Consecutive failures',p.consecutiveFailures],['Next retry',date(p.nextRetryAt)],['Last events processed',p.lastEventsProcessed],['Average sync duration',m.averageDurationMs===null?'—':m.averageDurationMs+' ms'],['Last error',p.lastError||'None']]);host.append(summary);const heading=document.createElement('h3');heading.textContent='Recent synchronization runs';heading.style.marginTop='22px';host.append(heading);if(!h.length){const empty=document.createElement('p');empty.textContent='No synchronization history recorded.';host.append(empty)}else host.append(table(['Finished','Outcome','Events','Error'],h.map(x=>[date(x.finishedAt),x.outcome,x.eventsProcessed,x.error||'—'])));const eventHeading=document.createElement('h3');eventHeading.textContent='Applied event timeline';eventHeading.style.marginTop='22px';host.append(eventHeading);try{const er=await fetch('/events?participantId='+encodeURIComponent(selected)+'&limit=100',{cache:'no-store'});if(!er.ok)throw new Error('Event history unavailable');const ed=await er.json();if(!ed.events.length){const empty=document.createElement('p');empty.textContent='No applied events recorded.';host.append(empty)}else host.append(table(['Observed','Sequence','Record','Operation','Action','Result','Revision'],ed.events.map(x=>[date(x.observedAt),x.sequence,x.recordId,x.operation,x.appliedAs,x.result,x.revision])))}catch(e){const warning=document.createElement('p');warning.className='error';warning.textContent=e.message;host.append(warning)}el('detail').hidden=false}).catch(e=>{el('detail').hidden=false;el('detailBody').textContent=e.message})};setInterval(refresh,30000);</script></body></html>";

export interface DiagnosticsServerOptions {
  port?: number;
  host?: "127.0.0.1" | "::1" | "localhost";
}

const ROUTES = new Set(["/healthz", "/diagnostics", "/participants", "/history", "/metrics", "/monitor", "/participant", "/events", "/audit", "/audit/history", "/audit/diff", "/provenance", "/provenance/history"]);

/**
 * Read-only local diagnostics HTTP server. It deliberately binds only to a
 * loopback interface; it is not an authenticated public monitoring service.
 */
export function createDiagnosticsServer(
  coordinator: SyncCoordinator,
  options: DiagnosticsServerOptions = {}
): Server {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new RangeError("port must be an integer between 0 and 65535");
  }

  return createServer((request, response) => {
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("X-Content-Type-Options", "nosniff");
    response.setHeader("Content-Type", "application/json; charset=utf-8");

    const pathname = new URL(request.url ?? "/", "http://127.0.0.1").pathname;
    const allowedMethod = pathname === "/audit/run" || pathname === "/provenance/run" ? "POST" : "GET";
    if (request.method !== allowedMethod) {
      response.writeHead(405, { Allow: allowedMethod });
      response.end(JSON.stringify({ error: "method_not_allowed" }));
      return;
    }
    if (!ROUTES.has(pathname) && pathname !== "/audit/run" && pathname !== "/provenance/run") {
      response.writeHead(404);
      response.end(JSON.stringify({ error: "not_found" }));
      return;
    }

    if (pathname === "/monitor") {
      response.setHeader("Content-Type", "text/html; charset=utf-8");
      response.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self';");
      response.writeHead(200);
      response.end(MONITOR_HTML);
      return;
    }
    if (pathname === "/healthz") {
      response.writeHead(200);
      response.end(JSON.stringify({ status: "ok", service: "aster-fep-observability" }));
      return;
    }
    if (pathname === "/participants") {
      response.writeHead(200);
      response.end(JSON.stringify({ participants: coordinator.listHealth() }));
      return;
    }
    if (pathname === "/metrics") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const since = url.searchParams.get("since") ?? undefined;
      try {
        const metrics = coordinator.getSyncMetrics(since);
        response.writeHead(200);
        response.end(JSON.stringify({ schema: "aster-fep-sync-metrics", version: "0.1-alpha", ...metrics }));
      } catch {
        if (!response.headersSent) {
          response.writeHead(400);
          response.end(JSON.stringify({ error: "invalid_since" }));
        }
      }
      return;
    }
    if (pathname === "/participant") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "participantId_required" }));
        return;
      }
      const diagnostic = coordinator.getDiagnostics().participants.find((item) => item.participantId === participantId);
      if (!diagnostic) {
        response.writeHead(404);
        response.end(JSON.stringify({ error: "participant_not_registered" }));
        return;
      }
      response.writeHead(200);
      response.end(JSON.stringify({
        schema: "aster-fep-participant-detail",
        version: "0.1-alpha",
        participant: diagnostic,
        history: coordinator.getSyncHistory(participantId, 100),
        metrics: coordinator.getSyncMetrics().participants.find((item) => item.participantId === participantId) ?? {
          participantId, runs: 0, successes: 0, errors: 0, eventsProcessed: 0,
          averageDurationMs: null, lastSuccessAt: null
        }
      }));
      return;
    }
    if (pathname === "/events") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "participantId_required" }));
        return;
      }
      const rawLimit = url.searchParams.get("limit");
      const limit = rawLimit === null ? 100 : Number(rawLimit);
      if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "invalid_limit" }));
        return;
      }
      if (!coordinator.listParticipants().includes(participantId)) {
        response.writeHead(404);
        response.end(JSON.stringify({ error: "participant_not_registered" }));
        return;
      }
      response.writeHead(200);
      response.end(JSON.stringify({ schema: "aster-fep-applied-event-history", version: "0.1-alpha",
        participantId, events: coordinator.getAppliedEvents(participantId, limit) }));
      return;
    }
    if (pathname === "/audit/run") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "participantId_required" }));
        return;
      }
      if (!coordinator.listParticipants().includes(participantId)) {
        response.writeHead(404);
        response.end(JSON.stringify({ error: "participant_not_registered" }));
        return;
      }
      const result = coordinator.saveIntegrityAudit(participantId);
      response.writeHead(201);
      response.end(JSON.stringify({ schema: "aster-fep-integrity-audit-snapshot", version: "0.1-alpha", ...result }));
      return;
    }
    if (pathname === "/audit/history") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "participantId_required" }));
        return;
      }
      if (!coordinator.listParticipants().includes(participantId)) {
        response.writeHead(404);
        response.end(JSON.stringify({ error: "participant_not_registered" }));
        return;
      }
      const rawLimit = url.searchParams.get("limit");
      const limit = rawLimit === null ? 50 : Number(rawLimit);
      try {
        const audits = coordinator.listIntegrityAudits(participantId, limit);
        response.writeHead(200);
        response.end(JSON.stringify({ schema: "aster-fep-integrity-audit-history", version: "0.1-alpha", participantId, audits }));
      } catch {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "invalid_limit" }));
      }
      return;
    }
    if (pathname === "/audit/diff") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "participantId_required" }));
        return;
      }
      if (!coordinator.listParticipants().includes(participantId)) {
        response.writeHead(404);
        response.end(JSON.stringify({ error: "participant_not_registered" }));
        return;
      }
      response.writeHead(200);
      response.end(JSON.stringify({ schema: "aster-fep-integrity-audit-diff", version: "0.1-alpha",
        diff: coordinator.diffIntegrityAudits(participantId) }));
      return;
    }
    if (pathname === "/provenance/run") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) { response.writeHead(400); response.end(JSON.stringify({ error: "participantId_required" })); return; }
      if (!coordinator.listParticipants().includes(participantId)) { response.writeHead(404); response.end(JSON.stringify({ error: "participant_not_registered" })); return; }
      const snapshot = coordinator.saveProvenanceCheck(participantId);
      response.writeHead(201);
      response.end(JSON.stringify({ schema: "aster-fep-provenance-snapshot", version: "0.1-alpha", ...snapshot }));
      return;
    }
    if (pathname === "/provenance/history") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) { response.writeHead(400); response.end(JSON.stringify({ error: "participantId_required" })); return; }
      if (!coordinator.listParticipants().includes(participantId)) { response.writeHead(404); response.end(JSON.stringify({ error: "participant_not_registered" })); return; }
      const rawLimit = url.searchParams.get("limit");
      const limit = rawLimit === null ? 50 : Number(rawLimit);
      try {
        const checks = coordinator.listProvenanceChecks(participantId, limit);
        response.writeHead(200);
        response.end(JSON.stringify({ schema: "aster-fep-provenance-history", version: "0.1-alpha", participantId, checks }));
      } catch { response.writeHead(400); response.end(JSON.stringify({ error: "invalid_limit" })); }
      return;
    }
    if (pathname === "/provenance") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) { response.writeHead(400); response.end(JSON.stringify({ error: "participantId_required" })); return; }
      if (!coordinator.listParticipants().includes(participantId)) { response.writeHead(404); response.end(JSON.stringify({ error: "participant_not_registered" })); return; }
      response.writeHead(200);
      response.end(JSON.stringify({ schema: "aster-fep-provenance-verification", version: "0.1-alpha",
        verification: coordinator.verifyProjectionProvenance(participantId),
        limitations: ["Checks local stored JSON against its locally stored SHA-256 digest only.", "Does not verify publisher identity, source authenticity, or a digital signature."] }));
      return;
    }
    if (pathname === "/audit") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "participantId_required" }));
        return;
      }
      if (!coordinator.listParticipants().includes(participantId)) {
        response.writeHead(404);
        response.end(JSON.stringify({ error: "participant_not_registered" }));
        return;
      }
      response.writeHead(200);
      response.end(JSON.stringify({ schema: "aster-fep-integrity-audit", version: "0.1-alpha",
        audit: coordinator.auditParticipant(participantId) }));
      return;
    }
    if (pathname === "/history") {
      const url = new URL(request.url ?? "/", "http://127.0.0.1");
      const participantId = url.searchParams.get("participantId");
      if (!participantId) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "participantId_required" }));
        return;
      }
      const rawLimit = url.searchParams.get("limit");
      const limit = rawLimit === null ? 100 : Number(rawLimit);
      if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "invalid_limit" }));
        return;
      }
      try {
        response.writeHead(200);
        response.end(JSON.stringify({ participantId, runs: coordinator.getSyncHistory(participantId, limit) }));
      } catch {
        response.writeHead(400);
        response.end(JSON.stringify({ error: "invalid_participant_id" }));
      }
      return;
    }
    response.writeHead(200);
    response.end(coordinator.exportDiagnostics());
  });
}

/** Start the server on loopback and resolve with its bound address. */
export async function listenDiagnosticsServer(
  server: Server,
  options: DiagnosticsServerOptions = {}
): Promise<{ host: string; port: number }> {
  const host = options.host ?? "127.0.0.1";
  const port = options.port ?? 0;
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error) => reject(error);
    server.once("error", onError);
    server.listen(port, host, () => {
      server.off("error", onError);
      resolve();
    });
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Diagnostics server did not bind a TCP address");
  return { host, port: address.port };
}
