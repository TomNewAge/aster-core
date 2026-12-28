import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, X509Certificate } from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "node:net";
import { PeerReliabilityStore } from "./peer-reliability.js";
import { SqliteSyncStore } from "./sqlite-store.js";
import { PeerAuditTransparencyService } from "./peer-audit-transparency.js";
import { HttpPeerAuditExternalPublisher } from "./peer-audit-receipt-http.js";
import { QuorumPeerAuditExternalPublisher } from "./peer-audit-receipt-quorum.js";

const pem = (key: ReturnType<typeof generateKeyPairSync>["publicKey"]) =>
  key.export({ type: "spki", format: "pem" }).toString();
const privatePem = (key: ReturnType<typeof generateKeyPairSync>["privateKey"]) =>
  key.export({ type: "pkcs8", format: "pem" }).toString();
function makeCertificates(dir: string) {
  const run = (args: string[]) => execFileSync("openssl", args, { stdio: "pipe" });
  for (const id of ["a", "b"])
    run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "ca-" + id + ".key"),
      "-out", join(dir, "ca-" + id + ".crt"), "-subj", "/CN=ASTER-Operator-" + id.toUpperCase() + "-CA", "-days", "2"]);
  for (const role of ["operator-a", "operator-b", "client-a", "client-b"]) {
    const id = role.endsWith("-a") ? "a" : "b";
    run(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, role + ".key"),
      "-out", join(dir, role + ".csr"), "-subj", "/CN=ASTER-" + role]);
    writeFileSync(join(dir, role + ".ext"), role.startsWith("client")
      ? "extendedKeyUsage=clientAuth\n"
      : "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n");
    run(["x509", "-req", "-in", join(dir, role + ".csr"), "-CA", join(dir, "ca-" + id + ".crt"),
      "-CAkey", join(dir, "ca-" + id + ".key"), "-CAcreateserial", "-out", join(dir, role + ".crt"),
      "-days", "1", "-extfile", join(dir, role + ".ext")]);
  }
  return {
    caA: readFileSync(join(dir, "ca-a.crt"), "utf8"),
    caB: readFileSync(join(dir, "ca-b.crt"), "utf8"),
    clientACert: readFileSync(join(dir, "client-a.crt"), "utf8"),
    clientAKey: readFileSync(join(dir, "client-a.key"), "utf8"),
    clientAFingerprint: new X509Certificate(readFileSync(join(dir, "client-a.crt"))).fingerprint256,
    clientBCert: readFileSync(join(dir, "client-b.crt"), "utf8"),
    clientBKey: readFileSync(join(dir, "client-b.key"), "utf8"),
    clientBFingerprint: new X509Certificate(readFileSync(join(dir, "client-b.crt"))).fingerprint256
  };
}
async function freePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  await new Promise<void>(resolve => server.close(() => resolve()));
  return port;
}
type Operator = { child: ChildProcess; port: number; config: string };
async function startOperator(config: string, port: number): Promise<Operator> {
  const entry = join(dirname(fileURLToPath(import.meta.url)), "peer-audit-receipt-server.js");
  const child = spawn(process.execPath, [entry, config], { stdio: ["ignore", "pipe", "pipe"] });
  let stdout = "", stderr = "";
  await new Promise<void>((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("operator process startup timed out: " + stderr)), 10000);
    child.stdout?.on("data", chunk => {
      stdout += chunk.toString();
      if (stdout.includes("receipt_operator_ready")) { clearTimeout(timeout); resolve(); }
    });
    child.stderr?.on("data", chunk => { stderr += chunk.toString(); });
    child.once("exit", code => { clearTimeout(timeout); reject(new Error("operator process exited during startup (" + code + "): " + stderr)); });
    child.once("error", error => { clearTimeout(timeout); reject(error); });
  });
  return { child, port, config };
}
async function stopOperator(operator: Operator): Promise<void> {
  if (operator.child.exitCode !== null || operator.child.killed) return;
  await new Promise<void>(resolve => {
    const force = setTimeout(() => { if (operator.child.exitCode === null) operator.child.kill("SIGKILL"); }, 3000);
    operator.child.once("exit", () => { clearTimeout(force); resolve(); });
    operator.child.kill("SIGTERM");
  });
}
test("two independently running receipt operators reach quorum and recover their own durable SQLite state", async () => {
  const root = mkdtempSync(join(tmpdir(), "aster-two-operators-"));
  const secrets = join(root, "secrets"), configDir = join(root, "config"), data = join(root, "data");
  const { mkdirSync } = await import("node:fs");
  mkdirSync(secrets); mkdirSync(configDir); mkdirSync(data);
  const cert = makeCertificates(secrets);
  const witnesses = ["witness-a", "witness-b", "witness-c"].map(id => ({ id, keys: generateKeyPairSync("ed25519") }));
  const receipts = ["operator-a", "operator-b"].map(id => ({ id, keys: generateKeyPairSync("ed25519") }));
  for (const witness of witnesses) writeFileSync(join(secrets, witness.id + ".pub.pem"), pem(witness.keys.publicKey));
  for (const receipt of receipts) {
    writeFileSync(join(secrets, receipt.id + "-receipt.key"), privatePem(receipt.keys.privateKey), { mode: 0o600 });
    writeFileSync(join(secrets, receipt.id + "-server.key"), readFileSync(join(secrets, receipt.id + ".key")), { mode: 0o600 });
    writeFileSync(join(secrets, receipt.id + "-server.crt"), readFileSync(join(secrets, receipt.id + ".crt")));
  }
  writeFileSync(join(secrets, "ca-a.crt"), cert.caA);
  writeFileSync(join(secrets, "ca-b.crt"), cert.caB);
  writeFileSync(join(secrets, "client-a.key"), cert.clientAKey, { mode: 0o600 });
  writeFileSync(join(secrets, "client-a.crt"), cert.clientACert);
  writeFileSync(join(secrets, "client-b.key"), cert.clientBKey, { mode: 0o600 });
  writeFileSync(join(secrets, "client-b.crt"), cert.clientBCert);
  const tokenA = "operator-a-test-token-with-sufficient-entropy-012345";
  const tokenB = "operator-b-test-token-with-sufficient-entropy-987654";
  writeFileSync(join(secrets, "operator-a.token"), tokenA, { mode: 0o600 });
  writeFileSync(join(secrets, "operator-b.token"), tokenB, { mode: 0o600 });
  const participant = "peer-audit:independent-process-test", setVersion = "witness-set-test";
  const portA = await freePort(); let portB = await freePort(); while (portB === portA) portB = await freePort();
  const ports = [portA, portB];
  const configs = receipts.map((receipt, index) => {
    const id = receipt.id, port = ports[index];
    const value = { publisherId: id, bearerTokenFile: "secrets/" + id + ".token",
      database: "data/" + id + ".sqlite", host: "127.0.0.1", port,
      tls: { keyFile: "secrets/" + id + "-server.key", certFile: "secrets/" + id + "-server.crt",
        caFile: "secrets/ca-" + (id === "operator-a" ? "a" : "b") + ".crt", allowedClientFingerprints: [id === "operator-a" ? cert.clientAFingerprint : cert.clientBFingerprint] },
      receiptSigningKeyFile: "secrets/" + id + "-receipt.key",
      witnessRegistry: { participantIds: [participant], setVersion, threshold: 2,
        witnesses: witnesses.map(w => ({ id: w.id, publicKeyFile: "secrets/" + w.id + ".pub.pem" })) } };
    const path = join(configDir, id + ".json");
    writeFileSync(path, JSON.stringify(value));
    return path;
  });
  let operators: Operator[] = [];
  const source = new PeerReliabilityStore(), localStore = new SqliteSyncStore();
  try {
    operators.push(await startOperator(configs[0], ports[0]));
    operators.push(await startOperator(configs[1], ports[1]));
    for (const witness of witnesses)
      localStore.registerPolicyWitness(participant, witness.id, pem(witness.keys.publicKey));
    localStore.createPolicyWitnessSet(participant, setVersion, 2, witnesses.map(w => w.id));
    const clients = receipts.map((receipt, index) => ({
      id: receipt.id, receiptPublicKeyPem: pem(receipt.keys.publicKey),
      publisher: new HttpPeerAuditExternalPublisher({ baseUrl: "https://127.0.0.1:" + ports[index],
        publisherId: receipt.id, bearerToken: index === 0 ? tokenA : tokenB,
        ca: index === 0 ? cert.caA : cert.caB, cert: index === 0 ? cert.clientACert : cert.clientBCert, key: index === 0 ? cert.clientAKey : cert.clientBKey, timeoutMs: 2000, maxAttempts: 2 })
    }));
    const publisher = new QuorumPeerAuditExternalPublisher({ members: clients, quorum: 2, primaryPublisherId: "operator-a" });
    const service = new PeerAuditTransparencyService(source, localStore, {
      peerId: "independent-process-test", witnessSetVersion: setVersion,
      witnesses: witnesses.slice(0, 2).map(w => ({ witness_id: w.id, private_key: w.keys.privateKey })),
      publisherId: "operator-a", publisherPublicKeyPem: pem(receipts[0].keys.publicKey), publisher
    });
    source.recordAudit("independent-process-test", "event-1", "created", { value: "separate hosts" }, Date.now());
    const first = await service.publish();
    assert.equal(first.receipt.statement.publisher_id, "operator-a");
    assert.equal((await publisher.fetchLatest(participant))?.checkpoint.statement.tree_size, 1);
    await stopOperator(operators[0]);
    const restartedA = await startOperator(configs[0], ports[0]);
    operators[0] = restartedA;
    assert.equal((await publisher.fetchLatest(participant))?.checkpoint.statement.tree_size, 1);
  } finally {
    await Promise.all(operators.map(stopOperator));
    source.close(); localStore.close(); rmSync(root, { recursive: true, force: true });
  }
});
