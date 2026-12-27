import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { request as httpsRequest } from "node:https";
import { readFileSync } from "node:fs";
import { once } from "node:events";
import { compareWitnessStatements } from "../fep-v0.2-witness-network/witness.mjs";

const nodes = [];
const definitions = [
  { id: "witness-a", host: "witness-a.example", port: 4201 },
  { id: "witness-b", host: "witness-b.example", port: 4202 },
  { id: "witness-c", host: "witness-c.example", port: 4203 }
];

async function startNode(definition, divergent = false) {
  const child = spawn(process.execPath, [new URL("./node.mjs", import.meta.url).pathname], {
    env: { ...process.env, FEP_WITNESS_ID: definition.id,
      FEP_WITNESS_PORT: String(definition.port),
      FEP_WITNESS_DIVERGENT: String(divergent) },
    stdio: ["ignore", "pipe", "pipe"]
  });
  nodes.push(child);
  let stdout = "", stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", chunk => { stdout += chunk; });
  child.stderr.on("data", chunk => { stderr += chunk; });
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const newline = stdout.indexOf("\n");
    if (newline >= 0) return { ...definition, ready: JSON.parse(stdout.slice(0, newline)), child };
    if (child.exitCode !== null) throw new Error("witness_failed_to_start: " + stderr);
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  throw new Error("witness_start_timeout: " + definition.id);
}

function tlsGet(node) {
  return new Promise((resolve, reject) => {
    const req = httpsRequest({
      hostname: node.host, port: node.port, path: "/statement", method: "GET",
      ca: readFileSync(process.env.FEP_TLS_CA), servername: node.host,
      rejectUnauthorized: true,
      lookup: (_hostname, options, callback) => options?.all
        ? callback(null, [{ address: "127.0.0.1", family: 4 }])
        : callback(null, "127.0.0.1", 4)
    }, response => {
      const chunks = [];
      response.on("data", chunk => chunks.push(chunk));
      response.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        if (response.statusCode !== 200) return reject(new Error("witness_http_error"));
        try { resolve(JSON.parse(body)); } catch { reject(new Error("invalid_witness_json")); }
      });
      response.on("error", reject);
    });
    req.on("error", reject);
    req.end();
  });
}

try {
  const started = await Promise.all(definitions.map(node => startNode(node)));
  const trustedKeys = Object.fromEntries(started.map(node =>
    [node.id, node.ready.publicKeyPem]));
  const statements = await Promise.all(started.map(tlsGet));
  const consistent = compareWitnessStatements(statements, trustedKeys);
  assert.equal(consistent.outcome, "consistent");
  assert.equal(consistent.validStatementCount, 3);

  // Run the divergent witness as a replacement instance on a free port;
  // the original witness process remains available for the availability check.
  const divergentNode = await startNode({ ...definitions[1], port: 4204 }, true);
  const divergentStatements = await Promise.all([
    tlsGet(started[0]), tlsGet(divergentNode), tlsGet(started[2])
  ]);
  const divergentTrust = { ...trustedKeys, [divergentNode.id]: divergentNode.ready.publicKeyPem };
  const conflict = compareWitnessStatements(divergentStatements, divergentTrust);
  assert.equal(conflict.outcome, "conflict");
  assert.equal(conflict.validStatementCount, 3);

  const unavailableNode = { ...started[2], port: 4299 };
  await assert.rejects(() => tlsGet(unavailableNode));

  console.log(JSON.stringify({
    demo: "FEP 0.2 three-process HTTPS witness interoperability",
    processes: started.map(node => ({ witnessId: node.id, port: node.port })),
    transport: "three separate Node.js processes over HTTPS/TLS with certificate and hostname verification",
    trustBootstrap: "public keys provisioned from each process startup channel as a local test trust directory",
    agreement: { outcome: consistent.outcome, validWitnessStatements: consistent.validStatementCount },
    equivocation: { outcome: conflict.outcome, competingHeads: conflict.conflicts[0].competingHeads.length },
    unavailableWitness: "request rejected",
    data: "synthetic only",
    limitations: [
      "Local test CA and loopback routing only; no external network or production DNS/egress controls",
      "Startup-channel key provisioning is a test trust bootstrap, not institutional enrollment",
      "No durable witness registry, quorum policy, anti-equivocation gossip, or production operations"
    ]
  }, null, 2));
} finally {
  const exits = nodes.map(child => child.exitCode !== null || child.signalCode !== null
    ? Promise.resolve()
    : new Promise(resolve => child.once("exit", resolve)));
  for (const child of nodes) {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
  }
  await Promise.all(exits);
}
