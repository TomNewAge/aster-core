import { createServer } from "node:https";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, createHash } from "node:crypto";
import canonicalize from "canonicalize";
import { SignJWT } from "jose";
import { ed25519JwkFingerprint } from "../fep-v0.2-trust-bootstrap/bootstrap.mjs";

const id = process.env.FEP_NODE_ID;
const port = Number(process.env.FEP_NODE_PORT);
if (!id || !Number.isInteger(port)) throw new Error("node_id_and_port_required");

const origin = id === "participant-a" ? "https://node-a.example" : "https://node-b.example";
const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const exported = publicKey.export({ format: "jwk" });
const jwk = { ...exported, kid: id + "-key-1", use: "sig", alg: "EdDSA",
  fep_status: "active", fep_not_before: "2026-01-01T00:00:00Z",
  fep_not_after: "2028-01-01T00:00:00Z" };
const fingerprint = ed25519JwkFingerprint(jwk);
const record = { id: id + "-record-001", publisher: { id }, revision: 1,
  title: "Synthetic public record from " + id };

const digest = createHash("sha256").update(Buffer.from(canonicalize(record), "utf8")).digest("base64url");
const proof = await new SignJWT({
  iss: origin, sub: record.id, publisher_id: id, record_digest: digest,
  revision: record.revision, protocol: "aster-fep", protocol_version: "0.2",
  iat: Math.floor(Date.now() / 1000)
}).setProtectedHeader({ alg: "EdDSA", typ: "ASTER-FEP-RECORD-PROOF", kid: jwk.kid }).sign(privateKey);

const server = createServer({
  key: readFileSync(process.env.FEP_TLS_KEY),
  cert: readFileSync(process.env.FEP_TLS_CERT)
}, (req, res) => {
  res.setHeader("content-type", "application/json; charset=utf-8");
  if (req.method === "GET" && req.url === "/.well-known/jwks.json") {
    res.setHeader("cache-control", "public, max-age=60");
    res.end(JSON.stringify({ keys: [jwk] }));
    return;
  }
  if (req.method === "GET" && req.url === "/record") {
    res.end(JSON.stringify({ participantId: id, origin, jwksUri: origin + "/.well-known/jwks.json",
      fingerprint, record, proof }));
    return;
  }
  res.statusCode = 404;
  res.end(JSON.stringify({ error: "not_found" }));
});
server.listen(port, "127.0.0.1", () => {
  process.stdout.write(JSON.stringify({ ready: true, id, port }) + "\n");
});
process.on("SIGTERM", () => server.close(() => process.exit(0)));
