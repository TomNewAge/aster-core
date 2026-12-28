import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { SqliteSyncStore } from "./sqlite-store.js";
import { createPeerAuditReceiptServer } from "./peer-audit-receipt-http.js";

interface WitnessConfig { id: string; publicKeyFile: string; }
interface Config {
  publisherId: string;
  bearerTokenFile: string;
  database: string;
  host: string;
  port: number;
  tls: { keyFile: string; certFile: string; caFile: string; allowedClientFingerprints: string[]; };
  receiptSigningKeyFile: string;
  witnessRegistry: { participantIds: string[]; setVersion: string; threshold: number; witnesses: WitnessConfig[]; };
}
function requiredFile(base: string, path: string): string {
  if (!path || path.startsWith("/") || path.split(/[\\/]/).includes("..")) throw new Error("config file paths must be relative to config directory");
  return resolve(base, path);
}
function load(path: string): Config {
  const value = JSON.parse(readFileSync(path, "utf8")) as Config;
  if (!value || !/^[A-Za-z0-9._:-]{1,128}$/.test(value.publisherId) ||
      !Number.isInteger(value.port) || value.port < 1 || value.port > 65535 ||
      !value.host || !value.database || !value.tls ||
      !Array.isArray(value.tls.allowedClientFingerprints) || value.tls.allowedClientFingerprints.length === 0 ||
      value.tls.allowedClientFingerprints.some(fingerprint => typeof fingerprint !== "string" || !/^(?:[a-fA-F0-9]{2}:?){32}$/.test(fingerprint)) ||
      !Array.isArray(value.witnessRegistry?.participantIds) || value.witnessRegistry.participantIds.length === 0 ||
      new Set(value.witnessRegistry.participantIds).size !== value.witnessRegistry.participantIds.length ||
      value.witnessRegistry.participantIds.some(id => typeof id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(id)) ||
      !/^[A-Za-z0-9._:-]{1,128}$/.test(value.witnessRegistry.setVersion) ||
      !Array.isArray(value.witnessRegistry.witnesses) || value.witnessRegistry.witnesses.length < 2 ||
      new Set(value.witnessRegistry.witnesses.map(w => w.id)).size !== value.witnessRegistry.witnesses.length ||
      value.witnessRegistry.witnesses.some(w => !w || typeof w.id !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(w.id) || typeof w.publicKeyFile !== "string") ||
      !Number.isInteger(value.witnessRegistry.threshold) || value.witnessRegistry.threshold < 2 ||
      value.witnessRegistry.threshold > value.witnessRegistry.witnesses.length)
    throw new TypeError("invalid independent receipt operator configuration");
  return value;
}
async function main(): Promise<void> {
  const configPath = resolve(process.argv[2] ?? "");
  if (!process.argv[2]) throw new Error("usage: node peer-audit-receipt-server.js <operator-config.json>");
  const config = load(configPath), base = resolve(configPath, "../..");
  const file = (path: string) => requiredFile(base, path);
  const store = new SqliteSyncStore(file(config.database));
  for (const participantId of config.witnessRegistry.participantIds) {
    const existing = store.getPolicyWitnessSet(participantId, config.witnessRegistry.setVersion);
    if (!existing) {
      for (const witness of config.witnessRegistry.witnesses)
        store.registerPolicyWitness(participantId, witness.id, readFileSync(file(witness.publicKeyFile), "utf8"));
      store.createPolicyWitnessSet(participantId, config.witnessRegistry.setVersion,
        config.witnessRegistry.threshold, config.witnessRegistry.witnesses.map(w => w.id));
    } else {
      if (existing.threshold !== config.witnessRegistry.threshold ||
          existing.witnesses.length !== config.witnessRegistry.witnesses.length)
        throw new Error("persisted witness set differs from immutable deployment configuration");
      for (const witness of config.witnessRegistry.witnesses) {
        const actual = existing.witnesses.find(w => w.witness_id === witness.id);
        if (!actual || actual.public_key_pem !== readFileSync(file(witness.publicKeyFile), "utf8"))
          throw new Error("persisted witness identity/key mismatch: " + witness.id);
      }
    }
  }
  const server = createPeerAuditReceiptServer({
    publisherId: config.publisherId,
    bearerToken: readFileSync(file(config.bearerTokenFile), "utf8").trim(),
    tls: { key: readFileSync(file(config.tls.keyFile), "utf8"), cert: readFileSync(file(config.tls.certFile), "utf8"),
      ca: readFileSync(file(config.tls.caFile), "utf8") },
    allowedClientFingerprints: config.tls.allowedClientFingerprints,
    receiptPrivateKeyPem: readFileSync(file(config.receiptSigningKeyFile), "utf8"),
    witnessStore: store,
    database: file(config.database)
  });
  const close = () => server.close(() => { store.close(); process.exit(0); });
  process.once("SIGTERM", close); process.once("SIGINT", close);
  server.listen(config.port, config.host, () => {
    process.stdout.write(JSON.stringify({ event: "receipt_operator_ready", publisherId: config.publisherId,
      host: config.host, port: config.port, witnessSet: config.witnessRegistry.setVersion }) + "\\n");
  });
}
main().catch(error => { process.stderr.write(String(error instanceof Error ? error.stack : error) + "\\n"); process.exitCode = 1; });
