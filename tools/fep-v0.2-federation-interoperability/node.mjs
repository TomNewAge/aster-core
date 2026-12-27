import { createServer } from "node:https";
import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { createWitnessStatement } from "../fep-v0.2-witness-network/witness.mjs";

const id = process.env.FEP_WITNESS_ID;
const port = Number(process.env.FEP_WITNESS_PORT);
const divergent = process.env.FEP_WITNESS_DIVERGENT === "true";
if (!id || !Number.isInteger(port)) throw new Error("witness_id_and_port_required");

const pair = generateKeyPairSync("ed25519");
const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" });
const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" });
const checkpoint = {
  version: 1, algorithm: "sha-256", entryCount: 42,
  headHash: divergent ? "f".repeat(64) : "a".repeat(64),
  checkpointHash: divergent ? "e".repeat(64) : "b".repeat(64),
  createdAt: "2026-12-27T03:00:00.000Z"
};
const created = createWitnessStatement({
  witnessId: id, logId: "federation/demo/audit", checkpoint,
  privateKeyPem, observedAt: "2026-12-27T03:01:00.000Z"
});
if (created.outcome !== "accepted") throw new Error("witness_statement_creation_failed");

const server = createServer({
  key: readFileSync(process.env.FEP_TLS_KEY),
  cert: readFileSync(process.env.FEP_TLS_CERT)
}, (req, res) => {
  res.setHeader("content-type", "application/json; charset=utf-8");
  if (req.method === "GET" && req.url === "/statement") {
    res.end(JSON.stringify(created.statement));
    return;
  }
  res.statusCode = 404;
  res.end(JSON.stringify({ error: "not_found" }));
});
server.listen(port, "127.0.0.1", () => {
  process.stdout.write(JSON.stringify({ ready: true, id, port, publicKeyPem }) + "\n");
});
process.on("SIGTERM", () => server.close(() => process.exit(0)));
