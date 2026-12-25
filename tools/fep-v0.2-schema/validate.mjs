import fs from "node:fs";
import path from "node:path";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";
import YAML from "yaml";

const root = process.cwd();
const readJson = (p) => JSON.parse(fs.readFileSync(path.join(root, p), "utf8"));
const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
addFormats(ajv);
const recordSchema = readJson("docs/schemas/humanity-record.schema.json");
const jwksSchema = readJson("docs/schemas/fep-v0.2-jwks.schema.json");
const envelopeSchema = readJson("docs/schemas/fep-v0.2-proof-envelope.schema.json");
ajv.addSchema(recordSchema);
const validateRecord = ajv.compile(recordSchema);
const validateJwks = ajv.compile(jwksSchema);
const validateEnvelope = ajv.compile(envelopeSchema);
const cases = [
  ["Humanity Record", validateRecord, readJson("docs/protocols/examples/v0.2/record.json")],
  ["FEP 0.2 JWKS", validateJwks, readJson("docs/protocols/examples/v0.2/jwks.json")],
  ["FEP 0.2 proof envelope", validateEnvelope, readJson("docs/protocols/examples/v0.2/proof-envelope.json")]
];
for (const [name, validate, value] of cases) {
  if (!validate(value)) {
    console.error(`FAIL: ${name}`);
    console.error(validate.errors);
    process.exitCode = 1;
  } else console.log(`PASS: ${name} matches its JSON Schema`);
}

// FEP key-set semantic invariants that JSON Schema cannot express across array items.
function validateJwksSemantics(jwks) {
  const keys = jwks?.keys;
  if (!Array.isArray(keys)) throw new Error("JWKS keys must be an array");
  const kids = new Set();
  for (const key of keys) {
    if (kids.has(key.kid)) throw new Error(`Duplicate kid: ${key.kid}`);
    kids.add(key.kid);
    const notBefore = Date.parse(key.fep_not_before);
    const notAfter = Date.parse(key.fep_not_after);
    if (!Number.isFinite(notBefore) || !Number.isFinite(notAfter) || notBefore >= notAfter) {
      throw new Error(`Invalid validity interval for kid: ${key.kid}`);
    }
    if (key.fep_status === "revoked") {
      const revokedAt = Date.parse(key.fep_revoked_at);
      if (!Number.isFinite(revokedAt)) throw new Error(`Invalid revocation timestamp for kid: ${key.kid}`);
    } else if (Object.hasOwn(key, "fep_revoked_at")) {
      throw new Error(`Non-revoked key must not declare fep_revoked_at: ${key.kid}`);
    }
  }
}
function expectJwksSemanticRejection(label, candidate) {
  let rejected = false;
  try { validateJwksSemantics(candidate); } catch { rejected = true; }
  if (!rejected) throw new Error(`Expected JWKS semantic rejection: ${label}`);
  console.log(`PASS: JWKS semantic validator rejects ${label}`);
}
const jwksFixture = readJson("docs/protocols/examples/v0.2/jwks.json");
validateJwksSemantics(jwksFixture);
console.log("PASS: JWKS semantic invariants accept the published fixture");
const duplicateKid = structuredClone(jwksFixture);
duplicateKid.keys.push({ ...duplicateKid.keys[0] });
expectJwksSemanticRejection("duplicate kid", duplicateKid);
const reversedInterval = structuredClone(jwksFixture);
reversedInterval.keys[0].fep_not_before = reversedInterval.keys[0].fep_not_after;
expectJwksSemanticRejection("empty validity interval", reversedInterval);
const activeWithRevocation = structuredClone(jwksFixture);
activeWithRevocation.keys[0].fep_revoked_at = "2026-12-01T00:00:00Z";
expectJwksSemanticRejection("revocation timestamp on active key", activeWithRevocation);

function expectJwksSchemaRejection(label, candidate) {
  if (validateJwks(candidate)) throw new Error(`Expected JWKS schema rejection: ${label}`);
  console.log(`PASS: JWKS schema rejects ${label}`);
}
const wrongCurve = structuredClone(jwksFixture);
wrongCurve.keys[0].crv = "X25519";
expectJwksSchemaRejection("unsupported curve", wrongCurve);
const privateMaterial = structuredClone(jwksFixture);
privateMaterial.keys[0].d = "synthetic-private-material";
expectJwksSchemaRejection("private JWK material", privateMaterial);
const revokedWithoutTimestamp = structuredClone(jwksFixture);
revokedWithoutTimestamp.keys[0].fep_status = "revoked";
expectJwksSchemaRejection("revoked key without fep_revoked_at", revokedWithoutTimestamp);
const invalidStatus = structuredClone(jwksFixture);
invalidStatus.keys[0].fep_status = "suspended";
expectJwksSchemaRejection("unknown key status", invalidStatus);
const openapiPath = "docs/protocols/openapi-v0.2-draft.yaml";
const spec = YAML.parse(fs.readFileSync(path.join(root, openapiPath), "utf8"));
if (spec.openapi !== "3.1.0") throw new Error("OpenAPI document must declare 3.1.0");
if (!spec.paths || Object.keys(spec.paths).length !== 4) throw new Error("Unexpected OpenAPI path set");
for (const [route, pathItem] of Object.entries(spec.paths)) {
  if (!pathItem.get?.responses || !pathItem.get.operationId) throw new Error(`Incomplete GET operation: ${route}`);
}
for (const ref of [
  "../schemas/fep-v0.2-jwks.schema.json",
  "../schemas/fep-v0.2-proof-envelope.schema.json"
]) {
  const target = path.resolve(root, path.dirname(openapiPath), ref);
  if (!fs.existsSync(target)) throw new Error(`Unresolved OpenAPI reference: ${ref}`);
  JSON.parse(fs.readFileSync(target, "utf8"));
}
console.log("PASS: OpenAPI external schema references resolve to valid JSON");
console.log("PASS: OpenAPI YAML parses and required 3.1.0 GET operations are present");
