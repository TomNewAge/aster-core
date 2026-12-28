import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, X509Certificate } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { request as httpsRequest } from "node:https";
import { PeerReliabilityStore } from "./peer-reliability.js";
import { SqliteSyncStore } from "./sqlite-store.js";
import { PeerAuditTransparencyService, type PeerAuditPublishedBundle, type PeerAuditPublicationPayload } from "./peer-audit-transparency.js";
import { HttpPeerAuditExternalPublisher, createPeerAuditReceiptServer } from "./peer-audit-receipt-http.js";

const pem = (key: ReturnType<typeof generateKeyPairSync>["publicKey"]) =>
  key.export({ type: "spki", format: "pem" }).toString();
function certs(dir: string) {
  const run = (args: string[]) => execFileSync("openssl", args, { stdio: "pipe" });
  run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, "ca.key"),
    "-out", join(dir, "ca.crt"), "-subj", "/CN=ASTER-Test-CA", "-days", "1"]);
  for (const role of ["server", "client"]) {
    run(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", join(dir, role + ".key"),
      "-out", join(dir, role + ".csr"), "-subj", "/CN=ASTER-Test-" + role]);
    writeFileSync(join(dir, role + ".ext"), role === "server"
      ? "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n"
      : "extendedKeyUsage=clientAuth\n");
    run(["x509", "-req", "-in", join(dir, role + ".csr"), "-CA", join(dir, "ca.crt"),
      "-CAkey", join(dir, "ca.key"), "-CAcreateserial", "-out", join(dir, role + ".crt"),
      "-days", "1", "-extfile", join(dir, role + ".ext")]);
  }
  return {
    ca: readFileSync(join(dir, "ca.crt"), "utf8"),
    serverCert: readFileSync(join(dir, "server.crt"), "utf8"),
    serverKey: readFileSync(join(dir, "server.key"), "utf8"),
    clientCert: readFileSync(join(dir, "client.crt"), "utf8"),
    clientKey: readFileSync(join(dir, "client.key"), "utf8"),
    clientFingerprint: new X509Certificate(readFileSync(join(dir, "client.crt"))).fingerprint256
  };
}
function getJson(url: string, ca: string, cert: string, key: string, token: string): Promise<any> {
  return new Promise((resolve, reject) => {
    const req = httpsRequest(url, { method: "GET", ca, cert, key,
      headers: { authorization: "Bearer " + token, accept: "application/json" } }, response => {
      const chunks: Buffer[] = [];
      response.on("data", chunk => chunks.push(Buffer.from(chunk)));
      response.on("end", () => {
        try { resolve({ status: response.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }); }
        catch (error) { reject(error); }
      });
    });
    req.on("error", reject); req.end();
  });
}
function postRaw(url: string, ca: string, cert: string, key: string, token: string, body: string): Promise<any> {
  return new Promise((resolve, reject) => {
    const req = httpsRequest(url, { method: "POST", ca, cert, key,
      headers: { authorization: "Bearer " + token, "content-type": "application/json",
        "content-length": String(Buffer.byteLength(body)) } }, response => {
      const chunks: Buffer[] = [];
      response.on("data", chunk => chunks.push(Buffer.from(chunk)));
      response.on("end", () => {
        try { resolve({ status: response.statusCode, body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }); }
        catch (error) { reject(error); }
      });
    });
    req.on("error", reject); req.end(body);
  });
}
function payloadOnly(bundle: PeerAuditPublishedBundle): PeerAuditPublicationPayload {
  return { schema: bundle.schema, participant_id: bundle.participant_id, checkpoint: bundle.checkpoint,
    consistency_proof: bundle.consistency_proof, inclusion_proofs: bundle.inclusion_proofs };
}
test("mTLS receipt service persists, signs, deduplicates and rejects replay/split-view publications", async () => {
  const dir = mkdtempSync(join(tmpdir(), "aster-peer-receipt-http-"));
  const source = new PeerReliabilityStore(), merkle = new SqliteSyncStore();
  const keys = certs(dir), receiptKeys = generateKeyPairSync("ed25519"), witness = generateKeyPairSync("ed25519");
  const participant = "peer-audit:peer:http";
  merkle.registerPolicyWitness(participant, "witness-1", pem(witness.publicKey));
  merkle.createPolicyWitnessSet(participant, "witness-v1", 1, ["witness-1"]);
  const publisherId = "independent-receipt-service", token = "test-only-high-entropy-token-0123456789";
  let server = createPeerAuditReceiptServer({ publisherId, bearerToken: token,
    tls: { key: keys.serverKey, cert: keys.serverCert, ca: keys.ca },
    allowedClientFingerprints: [keys.clientFingerprint], receiptPrivateKeyPem: receiptKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    witnessStore: merkle, database: join(dir, "receipts.sqlite"), maxBodyBytes: 4096 });
  const listen = async () => {
    await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen(0, "127.0.0.1", resolve); });
    return (server.address() as AddressInfo).port;
  };
  const port = await listen();
  const publisher = new HttpPeerAuditExternalPublisher({ baseUrl: `https://127.0.0.1:${port}`, publisherId,
    bearerToken: token, ca: keys.ca, cert: keys.clientCert, key: keys.clientKey, timeoutMs: 1500, maxAttempts: 2, retryBaseMs: 10 });
  const oversized = await postRaw(`https://127.0.0.1:${port}/v1/publications`, keys.ca, keys.clientCert, keys.clientKey,
    token, JSON.stringify({ oversized: "x".repeat(8192) }));
  assert.equal(oversized.status, 413);

  const service = new PeerAuditTransparencyService(source, merkle, { peerId: "peer:http", witnessSetVersion: "witness-v1",
    witnesses: [{ witness_id: "witness-1", private_key: witness.privateKey }], publisherId,
    publisherPublicKeyPem: pem(receiptKeys.publicKey), publisher });
  try {
    source.recordAudit("peer:http", "m1", "created", { value: 1 }, Date.now());
    const first = await service.publish();
    assert.equal(first.checkpoint.statement.tree_size, 1);
    assert.equal(service.status().anchored, true);
    const duplicate = await publisher.publish(payloadOnly(first));
    assert.deepEqual(duplicate, first.receipt);

    source.recordAudit("peer:http", "m2", "updated", { value: 2 }, Date.now() + 1);
    const second = await service.publish();
    assert.equal(second.checkpoint.statement.tree_size, 2);
    assert.ok(second.consistency_proof);
    assert.equal((await publisher.fetchLatest(participant))?.checkpoint.statement.tree_size, 2);
    await assert.rejects(() => publisher.publish(payloadOnly(first)), /publisher rejected request/);
    const health = await getJson(`https://127.0.0.1:${port}/healthz`, keys.ca, keys.clientCert, keys.clientKey, token);
    assert.equal(health.status, 200);
    const monitor = await getJson(`https://127.0.0.1:${port}/v1/monitor`, keys.ca, keys.clientCert, keys.clientKey, token);
    assert.equal(monitor.body.security_alerts, 1);
    const alerts = await getJson(`https://127.0.0.1:${port}/v1/alerts?limit=10`, keys.ca, keys.clientCert, keys.clientKey, token);
    assert.equal(alerts.body.alerts[0].event_type, "stale_replay");

    const reorderedStatement = Object.fromEntries(Object.entries(second.checkpoint.statement).reverse());
    const splitView = { ...payloadOnly(second), checkpoint: { ...second.checkpoint, statement: reorderedStatement } } as PeerAuditPublicationPayload;
    await assert.rejects(() => publisher.publish(splitView), /publisher rejected request/);
    const splitAlerts = await getJson(`https://127.0.0.1:${port}/v1/alerts?limit=10`, keys.ca, keys.clientCert, keys.clientKey, token);
    assert.equal(splitAlerts.body.alerts[0].event_type, "split_view");

    const duplicateSequence = structuredClone(payloadOnly(second));
    duplicateSequence.inclusion_proofs[1].audit_sequence = duplicateSequence.inclusion_proofs[0].audit_sequence;
    await assert.rejects(() => publisher.publish(duplicateSequence), /publisher rejected request/);
    assert.equal((await publisher.fetchLatest(participant))?.checkpoint.statement.tree_size, 2);

    const forged = structuredClone(second);
    forged.receipt.signature = "Zm9yZ2Vk";
    assert.throws(() => service.acceptExternalPublication(forged), /receipt signature or digest invalid/);

    await new Promise<void>(resolve => server.close(() => resolve()));
    server = createPeerAuditReceiptServer({ publisherId, bearerToken: token,
      tls: { key: keys.serverKey, cert: keys.serverCert, ca: keys.ca },
      allowedClientFingerprints: [keys.clientFingerprint], receiptPrivateKeyPem: receiptKeys.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      witnessStore: merkle, database: join(dir, "receipts.sqlite") });
    const restartedPort = await listen();
    const restarted = new HttpPeerAuditExternalPublisher({ baseUrl: `https://127.0.0.1:${restartedPort}`, publisherId,
      bearerToken: token, ca: keys.ca, cert: keys.clientCert, key: keys.clientKey, timeoutMs: 1500, maxAttempts: 1 });
    assert.equal((await restarted.fetchLatest(participant))?.checkpoint.statement.tree_size, 2);
    assert.equal(await restarted.fetchLatest("peer-audit:unknown"), null);
    const unreachable = new HttpPeerAuditExternalPublisher({ baseUrl: "https://127.0.0.1:1", publisherId,
      bearerToken: token, ca: keys.ca, cert: keys.clientCert, key: keys.clientKey, timeoutMs: 300, maxAttempts: 1 });
    await assert.rejects(() => unreachable.fetchLatest(participant));
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()));
    source.close(); merkle.close(); rmSync(dir, { recursive: true, force: true });
  }
});
