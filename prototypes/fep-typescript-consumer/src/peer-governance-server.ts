import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { PeerGovernance } from "./peer-observability.js";
import { PeerGovernanceSecurity, type PeerGovernanceCredential } from "./peer-governance-security.js";
import type { PeerAuditTransparencyService, PeerAuditPublishedBundle } from "./peer-audit-transparency.js";

export interface PeerGovernanceServerOptions {
  /** Optional bootstrap operator secret; minimum 32 UTF-8 bytes when supplied. */
  operatorToken?: string;
  operatorId?: string;
  adminToken?: string;
  adminId?: string;
  credentials?: PeerGovernanceCredential[];
  rateLimitWindowMs?: number;
  rateLimitMaxRequests?: number;
  host?: "127.0.0.1" | "::1" | "localhost";
  port?: number;
  maxBodyBytes?: number;
  credentialTtlMs?: number;
  maxCredentials?: number;
  /** Optional separately persisted Merkle/witness service for peer audit anchoring. */
  auditTransparency?: PeerAuditTransparencyService;
}

const CONSOLE_HTML = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ASTER-CORE · Peer Governance</title>
<style>body{font:15px system-ui;background:#101719;color:#edf2ed;margin:0 auto;padding:24px;max-width:1100px}h1{font-size:30px}small,.muted{color:#a7b3ae}input,button{padding:10px;border-radius:8px;border:1px solid #53615b;background:#202d29;color:inherit}button{background:#e5a15b;color:#17201d;font-weight:700;cursor:pointer}section{background:#192322;border:1px solid #2a3935;border-radius:12px;padding:16px;margin:14px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}.metric{font-size:26px;font-weight:700}table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:9px;border-bottom:1px solid #33413c;overflow-wrap:anywhere}.error{color:#ff9b91}@media(max-width:600px){body{padding:14px}}</style>
<body><h1>Peer Governance</h1><p class="muted">Authenticated local operator view · FEP 0.1-alpha</p><section><label>Governance bearer token <input id="token" type="password" autocomplete="off" style="width:min(440px,90%)"></label> <button id="load">Connect / refresh</button><p id="status" class="muted">Token is kept only in this page's memory.</p></section><section id="admin-tools" hidden><h2>Administrator controls</h2><label>Operator ID <input id="rotate-target" maxlength="128" autocomplete="off"></label> <button id="rotate-token">Rotate operator token</button> <button id="revoke-token">Revoke operator tokens</button><p id="rotated-token" class="muted"></p></section><section><h2>Network summary</h2><div id="summary" class="grid"></div></section><section><h2>Peer health</h2><div id="peers"></div></section><section><h2>Incidents</h2><div id="incidents"></div></section><section><h2>Dead letters</h2><div id="dead"></div></section><section><h2>Audit trail</h2><div id="audit"></div></section>
<script>
const el=id=>document.getElementById(id);let token='';const esc=x=>String(x??'—');function table(head,rows){const t=document.createElement('table'),h=document.createElement('tr');head.forEach(x=>{const c=document.createElement('th');c.textContent=x;h.append(c)});const a=document.createElement('thead');a.append(h);t.append(a);const b=document.createElement('tbody');rows.forEach(row=>{const tr=document.createElement('tr');row.forEach(v=>{const c=document.createElement('td');if(v instanceof Node)c.append(v);else c.textContent=esc(v);tr.append(c)});b.append(tr)});t.append(b);return t}
async function api(path,method='GET',body){const r=await fetch('/peer-governance/api'+path,{method,headers:{Authorization:'Bearer '+token,...(body?{'Content-Type':'application/json'}:{})},body:body?JSON.stringify(body):undefined,cache:'no-store'});const d=await r.json();if(!r.ok)throw new Error(d.error||'request_failed');return d}
async function refresh(){token=el('token').value;if(!token){el('status').textContent='Enter the operator token.';return}el('status').textContent='Loading…';try{const identity=await api('/auth');el('admin-tools').hidden=identity.role!=='administrator';const [s,p,i,d,a]=await Promise.all(['/summary','/peers','/incidents','/dead-letters','/audit?limit=100'].map(x=>api(x)));el('summary').replaceChildren();Object.entries(s.summary).forEach(([k,v])=>{const x=document.createElement('div');x.innerHTML='<small></small><div class="metric"></div>';x.firstChild.textContent=k;x.lastChild.textContent=esc(v);el('summary').append(x)});el('peers').replaceChildren(table(['Peer','Health','Reasons','Pending','In flight','Delivered','Dead','Circuit'],p.peers.map(x=>[x.peerId,x.health,x.reasons.join(', '),x.metrics.pending,x.metrics.inFlight,x.metrics.delivered,x.metrics.dead,x.metrics.circuitState])));el('incidents').replaceChildren(table(['Peer','From','To','Reasons','Opened','Resolved'],i.incidents.map(x=>[x.peerId,x.from,x.to,x.reasons.join(', '),new Date(x.openedAt).toLocaleString(),x.resolvedAt?new Date(x.resolvedAt).toLocaleString():'Open'])));el('dead').replaceChildren(table(['Peer','Message','Attempts','Last error','Action'],d.items.map(x=>{const b=document.createElement('button');b.textContent='Retry';b.addEventListener('click',async()=>{if(!confirm('Requeue this message for delivery?'))return;try{await api('/dead-letters/retry','POST',{peerId:x.peerId,messageId:x.messageId});await refresh()}catch(e){el('status').textContent=e.message}});return [x.peerId,x.messageId,x.attempts,x.lastError,b]})));el('audit').replaceChildren(table(['Time','Peer','Message','Event','Detail'],a.entries.map(x=>[new Date(x.occurredAt).toLocaleString(),x.peerId,x.messageId,x.event,JSON.stringify(x.detail)])));el('status').textContent='Authenticated as '+identity.operatorId+' · '+identity.role+' · expires '+new Date(identity.expiresAt).toLocaleString()+' · refreshed '+new Date().toLocaleTimeString()}catch(e){el('status').textContent=e.message;el('status').className='error'}}el('load').addEventListener('click',refresh);el('rotate-token').addEventListener('click',async()=>{const operatorId=el('rotate-target').value.trim();if(!operatorId){el('rotated-token').textContent='Enter an operator ID.';return}if(!confirm('Revoke all active credentials for '+operatorId+' and issue one replacement token?'))return;try{const result=await api('/tokens/rotate','POST',{operatorId});el('rotated-token').textContent='NEW TOKEN — copy it now; it will not be shown again: '+result.token+' · expires '+new Date(result.expiresAt).toLocaleString();el('status').textContent='Token rotated persistently for '+operatorId+'.'}catch(e){el('status').textContent=e.message;el('status').className='error'}});el('revoke-token').addEventListener('click',async()=>{const operatorId=el('rotate-target').value.trim();if(!operatorId){el('rotated-token').textContent='Enter an operator ID.';return}if(!confirm('Revoke every active token for '+operatorId+'? This cannot be undone.'))return;try{const result=await api('/tokens/revoke','POST',{operatorId});el('rotated-token').textContent='Revoked '+result.revokedCount+' credential(s) for '+operatorId+'.';el('status').textContent='Revocation persisted.'}catch(e){el('status').textContent=e.message;el('status').className='error'}});
</script></body></html>`;

const auditTransparencyServers = new WeakMap<Server, PeerAuditTransparencyService>();

function isJsonContentType(value: string | undefined): boolean { return (value ?? '').split(';', 1)[0].trim().toLowerCase() === 'application/json'; }
function json(response: ServerResponse, status: number, value: unknown): void {
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'" });
  response.end(JSON.stringify(value));
}
async function readBody(request: IncomingMessage, maxBytes: number): Promise<unknown> {
  const chunks: Buffer[] = []; let size = 0;
  for await (const chunk of request) {
    const part = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += part.length;
    if (size > maxBytes) throw Object.assign(new Error("body_too_large"), { status: 413 });
    chunks.push(part);
  }
  let value: unknown;
  try { value = JSON.parse(Buffer.concat(chunks).toString("utf8")); }
  catch { throw Object.assign(new Error("invalid_json"), { status: 400 }); }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw Object.assign(new Error("invalid_body"), { status: 400 });
  return value;
}

/** Bearer-authenticated local operator API. No unauthenticated governance data or mutation route is exposed. */
export function createPeerGovernanceServer(governance: PeerGovernance, options: PeerGovernanceServerOptions): Server {
  const host = options.host ?? "127.0.0.1", port = options.port ?? 0, maxBodyBytes = options.maxBodyBytes ?? 4096;
  if (options.operatorToken !== undefined && Buffer.byteLength(options.operatorToken, "utf8") < 32) throw new RangeError("operatorToken must contain at least 32 UTF-8 bytes");
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new RangeError("invalid port");
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 128 || maxBodyBytes > 65536) throw new RangeError("invalid maxBodyBytes");
  const security = new PeerGovernanceSecurity({ operatorToken: options.operatorToken, operatorId: options.operatorId,
    adminToken: options.adminToken, adminId: options.adminId, credentials: options.credentials,
    windowMs: options.rateLimitWindowMs, maxRequests: options.rateLimitMaxRequests,
    database: governance.store.db, credentialTtlMs: options.credentialTtlMs, maxCredentials: options.maxCredentials });
  const server = createServer(async (request, response) => {
    response.setHeader("X-Content-Type-Options", "nosniff");
    const path = new URL(request.url ?? "/", "http://127.0.0.1").pathname;
    if (path === "/peer-governance" || path === "/peer-governance/") {
      if (request.method !== "GET") return json(response, 405, { error: "method_not_allowed" });
      response.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'",
        "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer" });
      response.end(CONSOLE_HTML); return;
    }
    if (!path.startsWith("/peer-governance/api/")) return json(response, 404, { error: "not_found" });
    const authorization = request.headers.authorization;
    const token = typeof authorization === "string" && authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
    const principal = security.authenticate(token);
    const client = request.socket.remoteAddress ?? "unknown";
    const limit = security.limit(principal ? `${client}:${principal.tokenId}` : `${client}:unauthenticated`);
    if (!limit.allowed) { response.setHeader("Retry-After", String(limit.retryAfterSeconds)); return json(response, 429, { error: "rate_limited" }); }
    if (!principal) return json(response, 401, { error: "unauthorized" });
    response.setHeader("RateLimit-Limit", String(options.rateLimitMaxRequests ?? 60));
    response.setHeader("RateLimit-Remaining", String(limit.remaining));
    const url = new URL(request.url ?? "/", "http://127.0.0.1");
    try {
      if (request.method === "GET" && path === "/peer-governance/api/auth") return json(response, 200, { schema: "aster-peer-governance-identity", operatorId: principal.operatorId, role: principal.role, expiresAt: principal.expiresAt });
      if (request.method === "GET" && path === "/peer-governance/api/summary") return json(response, 200, { schema: "aster-peer-governance-summary", summary: governance.summary() });
      if (request.method === "GET" && path === "/peer-governance/api/peers") return json(response, 200, { schema: "aster-peer-health-list", peers: governance.inspectAll() });
      if (request.method === "GET" && path === "/peer-governance/api/incidents") {
        const peerId = url.searchParams.get("peerId") ?? undefined;
        return json(response, 200, { schema: "aster-peer-incidents", incidents: governance.incidents(peerId) });
      }
      if (request.method === "GET" && path === "/peer-governance/api/audit") {
        const limit = url.searchParams.has("limit") ? Number(url.searchParams.get("limit")) : 100;
        if (!Number.isInteger(limit) || limit < 1 || limit > 1000) return json(response, 400, { error: "invalid_limit" });
        return json(response, 200, { schema: "aster-peer-audit", entries: governance.audit(url.searchParams.get("peerId") ?? undefined, limit) });
      }
      if (request.method === "GET" && path === "/peer-governance/api/audit/export") {
        const bundle = governance.store.exportAuditBundle();
        return json(response, 200, bundle);
      }
      if (path.startsWith("/peer-governance/api/audit/transparency/")) {
        const transparency = options.auditTransparency;
        if (!transparency) return json(response, 503, { error: "audit_transparency_not_configured" });
        if (request.method === "GET" && path === "/peer-governance/api/audit/transparency/status")
          return json(response, 200, { schema: "aster-peer-audit-transparency-status", status: transparency.status() });
        if (request.method === "GET" && path === "/peer-governance/api/audit/transparency/proof") {
          const sequence = Number(url.searchParams.get("sequence"));
          if (!Number.isSafeInteger(sequence) || sequence < 1) return json(response, 400, { error: "invalid_audit_sequence" });
          return json(response, 200, { schema: "aster-peer-audit-inclusion-proof", ...transparency.getInclusionProof(sequence) });
        }
        if (request.method === "POST" && path === "/peer-governance/api/audit/transparency/publish") {
          if (principal.role !== "administrator") return json(response, 403, { error: "forbidden" });
          const publication = await transparency.publish();
          return json(response, 200, { schema: "aster-peer-audit-merkle-publication-response", publication });
        }
        if (request.method === "POST" && path === "/peer-governance/api/audit/transparency/verify") {
          if (principal.role !== "administrator") return json(response, 403, { error: "forbidden" });
          if (!isJsonContentType(request.headers["content-type"])) return json(response, 415, { error: "application_json_required" });
          const body = await readBody(request, maxBodyBytes) as Record<string, unknown>;
          const allowed = ["schema", "participant_id", "checkpoint", "consistency_proof", "inclusion_proofs", "receipt"];
          if (Object.keys(body).some(k => !allowed.includes(k))) return json(response, 400, { error: "invalid_audit_publication" });
          const result = transparency.acceptExternalPublication(body as unknown as PeerAuditPublishedBundle);
          return json(response, 200, { schema: "aster-peer-audit-external-receipt-verification", result });
        }
      }
      if (request.method === "GET" && path === "/peer-governance/api/dead-letters") {
        return json(response, 200, { schema: "aster-peer-dead-letters", items: governance.deadLetters(url.searchParams.get("peerId") ?? undefined) });
      }
      if (request.method === "POST" && path === "/peer-governance/api/tokens/rotate") {
        if (principal.role !== "administrator") return json(response, 403, { error: "forbidden" });
        if (!isJsonContentType(request.headers["content-type"])) return json(response, 415, { error: "application_json_required" });
        const body = await readBody(request, maxBodyBytes) as Record<string, unknown>;
        if (typeof body.operatorId !== "string" || Object.keys(body).some(k => k !== "operatorId")) return json(response, 400, { error: "invalid_rotation_request" });
        const rotated = security.rotate(principal, body.operatorId, mutation => {
          governance.store.recordAudit("system:governance", null, "operator_token_rotated",
            { actorId: principal.operatorId, actorRole: principal.role, actorTokenId: principal.tokenId,
              targetOperatorId: mutation.operatorId, targetTokenId: mutation.tokenId, expiresAt: mutation.expiresAt }, Date.now());
        });
        return json(response, 200, { schema: "aster-peer-token-rotation", operatorId: rotated.operatorId, token: rotated.token,
          expiresAt: rotated.expiresAt, warning: "Store this token now; it is returned only once. The credential digest and expiry are persisted in SQLite." });
      }
      if (request.method === "POST" && path === "/peer-governance/api/tokens/revoke") {
        if (principal.role !== "administrator") return json(response, 403, { error: "forbidden" });
        if (!isJsonContentType(request.headers["content-type"])) return json(response, 415, { error: "application_json_required" });
        const body = await readBody(request, maxBodyBytes) as Record<string, unknown>;
        if (typeof body.operatorId !== "string" || Object.keys(body).some(k => k !== "operatorId")) return json(response, 400, { error: "invalid_revocation_request" });
        const revoked = security.revoke(principal, body.operatorId, mutation => {
          governance.store.recordAudit("system:governance", null, "operator_credentials_revoked",
            { actorId: principal.operatorId, actorRole: principal.role, actorTokenId: principal.tokenId,
              targetOperatorId: mutation.operatorId, revokedCount: mutation.revokedCount }, mutation.revokedAt);
        });
        return json(response, 200, { schema: "aster-peer-token-revocation", operatorId: revoked.operatorId,
          revokedCount: revoked.revokedCount, revokedAt: revoked.revokedAt });
      }
      if (request.method === "POST" && path === "/peer-governance/api/dead-letters/retry") {
        if (!isJsonContentType(request.headers["content-type"])) return json(response, 415, { error: "application_json_required" });
        const body = await readBody(request, maxBodyBytes) as Record<string, unknown>;
        if (typeof body.peerId !== "string" || !body.peerId.trim() || body.peerId.length > 256 ||
            typeof body.messageId !== "string" || !body.messageId.trim() || body.messageId.length > 256 ||
            Object.keys(body).some(k => k !== "peerId" && k !== "messageId")) return json(response, 400, { error: "invalid_replay_request" });
        governance.store.db.exec("BEGIN IMMEDIATE");
        try {
          const item = governance.retryDeadLetter(body.peerId, body.messageId);
          governance.store.recordAudit(body.peerId, body.messageId, "operator_action",
            { action: "dead_letter_manual_replay", operatorId: principal.operatorId, role: principal.role, tokenId: principal.tokenId }, Date.now());
          governance.store.db.exec("COMMIT");
          return json(response, 200, { schema: "aster-peer-dead-letter-replay", item });
        } catch (error) {
          governance.store.db.exec("ROLLBACK");
          throw error;
        }
      }
      const known = ["/peer-governance/api/auth", "/peer-governance/api/summary", "/peer-governance/api/peers", "/peer-governance/api/incidents", "/peer-governance/api/audit", "/peer-governance/api/audit/export", "/peer-governance/api/audit/transparency/status", "/peer-governance/api/audit/transparency/proof", "/peer-governance/api/audit/transparency/publish", "/peer-governance/api/audit/transparency/verify", "/peer-governance/api/dead-letters", "/peer-governance/api/tokens/rotate", "/peer-governance/api/tokens/revoke", "/peer-governance/api/dead-letters/retry"];
      return json(response, known.includes(path) ? 405 : 404, { error: known.includes(path) ? "method_not_allowed" : "not_found" });
    } catch (error) {
      const status = typeof error === "object" && error !== null && "status" in error ? Number((error as {status:number}).status) : 409;
      const rawCode = error instanceof Error ? error.message : "";
      const safeCode = /^[a-z][a-z0-9_]{0,63}$/.test(rawCode) ? rawCode : "governance_request_failed";
      return json(response, status >= 400 && status <= 599 ? status : 409, { error: safeCode });
    }
  }).on("listening", () => { /* host is validated by listen() caller; no implicit public bind */ });
  if (options.auditTransparency) auditTransparencyServers.set(server, options.auditTransparency);
  return server;
}

export async function listenPeerGovernanceServer(server: Server, options: Pick<PeerGovernanceServerOptions, "host" | "port"> = {}): Promise<{host:string;port:number}> {
  const host = options.host ?? "127.0.0.1", port = options.port ?? 0;
  const auditTransparency = auditTransparencyServers.get(server);
  if (auditTransparency) await auditTransparency.synchronizeOnStartup();
  await new Promise<void>((resolve, reject) => {
    const onError = (error: Error) => reject(error);
    server.once("error", onError);
    server.listen(port, host, () => { server.off("error", onError); resolve(); });
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("peer governance server did not bind a TCP address");
  return { host, port: address.port };
}
