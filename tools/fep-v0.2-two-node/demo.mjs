import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { request as httpsRequest } from "node:https";
import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { createKeyResolver } from "../fep-v0.2-key-resolver/resolver.mjs";
import { verifyFepProof } from "../fep-v0.2-verification/verify.mjs";
import { evaluateParticipantTrust } from "../fep-v0.2-trust-bootstrap/bootstrap.mjs";

const root = new URL("./node.mjs", import.meta.url);
const nodes = [];
const definitions = [
  { id: "participant-a", port: 4101, origin: "https://node-a.example" },
  { id: "participant-b", port: 4102, origin: "https://node-b.example" }
];

async function startNode(definition) {
  const child = spawn(process.execPath, [root.pathname], {
    env: { ...process.env, FEP_NODE_ID: definition.id, FEP_NODE_PORT: String(definition.port) },
    stdio: ["ignore", "pipe", "pipe"]
  });
  nodes.push(child);
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const newline = stdout.indexOf("\n");
    if (newline >= 0) return { ...definition, ready: JSON.parse(stdout.slice(0, newline)), child };
    if (child.exitCode !== null) throw new Error("node_failed_to_start: " + stderr);
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error("node_start_timeout: " + definition.id);
}

async function getRecord(node) {
  const response = await tlsFetch(node.origin + "/record", { method: "GET", headers: {} }, node.port);
  if (!response.ok) throw new Error("record_endpoint_unavailable");
  return response.json();
}

function tlsFetch(logicalUrl, options, port) {
  const parsed = new URL(logicalUrl);
  return new Promise((resolve, reject) => {
    const request = httpsRequest({
      hostname: parsed.hostname, port, path: parsed.pathname, method: options.method,
      headers: options.headers, ca: readFileSync(process.env.FEP_TLS_CA),
      servername: parsed.hostname, rejectUnauthorized: true,
      lookup: (_hostname, options, callback) => options?.all
        ? callback(null, [{ address: "127.0.0.1", family: 4 }])
        : callback(null, "127.0.0.1", 4)
    }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => resolve(new Response(Buffer.concat(chunks), {
        status: response.statusCode, headers: response.headers
      })));
      response.on("error", reject);
    });
    const abort = () => request.destroy(new Error("request_aborted"));
    if (options.signal?.aborted) abort();
    else options.signal?.addEventListener("abort", abort, { once: true });
    request.on("error", reject);
    request.end();
  });
}

function resolverFor(node, localTrustAnchors, fault = "none") {
  const portByHost = new Map(definitions.map((entry) => [new URL(entry.origin).host, entry.port]));
  const baseResolver = createKeyResolver({
    fetchImpl: async (logicalUrl, options) => {
      const parsed = new URL(logicalUrl);
      const port = portByHost.get(parsed.host);
      if (!port) throw new Error("unknown_test_node");
      // Resolve the logical HTTPS hostname to loopback while retaining TLS hostname verification.
      if (fault === "unavailable") throw new Error("simulated_remote_unavailable");
      const response = await tlsFetch(logicalUrl, options, port);
      if (fault !== "substitute-key" || !response.ok) return response;
      const body = await response.json();
      const { publicKey: substitutePublicKey } = generateKeyPairSync("ed25519");
      const substituteJwk = substitutePublicKey.export({ format: "jwk" });
      body.keys = body.keys.map((key) => ({ ...key, x: substituteJwk.x }));
      return new Response(JSON.stringify(body), { status: response.status, headers: response.headers });
    }
  });
  return {
    async resolve(input) {
      const resolved = await baseResolver.resolve(input);
      if (resolved.outcome !== "found") return resolved;
      const decision = evaluateParticipantTrust({
        trustAnchors: localTrustAnchors,
        participantId: node.participantId,
        participantOrigin: input.participantOrigin,
        jwksUri: input.jwksUrl,
        jwk: resolved.key
      });
      return decision.outcome === "trusted"
        ? resolved
        : { outcome: decision.outcome, reason: decision.reason };
    }
  };
}

function anchorFor(remote) {
  return {
    participant_id: remote.participantId,
    origin: remote.origin,
    jwks_uri: remote.jwksUri,
    key_fingerprint: remote.fingerprint,
    fingerprint_algorithm: "sha-256",
    status: "active"
  };
}

try {
  const A = await startNode(definitions[0]);
  const B = await startNode(definitions[1]);
  const [recordA, recordB] = await Promise.all([getRecord(A), getRecord(B)]);
  await assert.rejects(
    () => tlsFetch("https://untrusted-name.example/record", { method: "GET", headers: {} }, A.port),
    /certificate|hostname|altname/i
  );
  Object.assign(A, recordA);
  Object.assign(B, recordB);

  // Independent processes serve their own JWKS over separate loopback HTTPS listeners.
  const resolverA = resolverFor(B, [anchorFor(B)]);
  const resolverB = resolverFor(A, [anchorFor(A)]);

  const bAtA = await verifyFepProof({
    record: recordB.record, proofJws: recordB.proof,
    participantOrigin: B.origin, jwksUrl: B.origin + "/.well-known/jwks.json",
    resolver: resolverA
  });
  const aAtB = await verifyFepProof({
    record: recordA.record, proofJws: recordA.proof,
    participantOrigin: A.origin, jwksUrl: A.origin + "/.well-known/jwks.json",
    resolver: resolverB
  });
  assert.equal(bAtA.outcome, "valid", JSON.stringify(bAtA));
  assert.equal(aAtB.outcome, "valid", JSON.stringify(aAtB));

  const tampered = { ...recordB.record, title: "Modified after signing" };
  const tamperedResult = await verifyFepProof({
    record: tampered, proofJws: recordB.proof,
    participantOrigin: B.origin, jwksUrl: B.origin + "/.well-known/jwks.json",
    resolver: resolverA
  });
  assert.equal(tamperedResult.outcome, "invalid");
  assert.equal(tamperedResult.reason, "claim_binding_mismatch:record_digest");

  const proofKid = JSON.parse(Buffer.from(recordB.proof.split(".")[0], "base64url").toString("utf8")).kid;
  const resolveInput = {
    participantOrigin: B.origin,
    jwksUrl: B.origin + "/.well-known/jwks.json",
    kid: proofKid
  };
  const substitutedKey = await resolverFor(B, [anchorFor(B)], "substitute-key").resolve(resolveInput);
  assert.equal(substitutedKey.outcome, "key_mismatch", JSON.stringify(substitutedKey));

  const unavailable = await resolverFor(B, [anchorFor(B)], "unavailable").resolve(resolveInput);
  assert.equal(unavailable.outcome, "unavailable", JSON.stringify(unavailable));

  const unknownTrust = await verifyFepProof({
    record: recordB.record, proofJws: recordB.proof,
    participantOrigin: B.origin, jwksUrl: B.origin + "/.well-known/jwks.json",
    resolver: resolverFor(B, [])
  });
  assert.equal(unknownTrust.outcome, "unknown_participant");

  console.log(JSON.stringify({
    demo: "FEP 0.2 separate-process two-node TLS federation",
    processes: [A.ready, B.ready],
    transport: "HTTPS/TLS between independent child processes via loopback address mapping",
    jwks: "fetched over HTTPS with certificate-chain and hostname verification",
    tlsHostnameMismatch: "rejected",
    crossVerification: { A_verifies_B: bAtA.outcome, B_verifies_A: aAtB.outcome },
    tamperedRecord: tamperedResult.outcome,
    missingLocalTrustAnchor: unknownTrust.outcome,
    substitutedPublicKey: substitutedKey.outcome,
    remoteUnavailable: unavailable.outcome,
    data: "synthetic only",
    limitations: ["Local test CA only; no external network; no production DNS/egress controls"]
  }, null, 2));
} finally {
  for (const child of nodes) child.kill("SIGTERM");
  await Promise.all(nodes.map((child) => once(child, "exit").catch(() => undefined)));
}
