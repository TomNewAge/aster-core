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
const v02RecordSchema = readJson("docs/schemas/fep-v0.2-humanity-record.schema.json");
const jwksSchema = readJson("docs/schemas/fep-v0.2-jwks.schema.json");
const envelopeSchema = readJson("docs/schemas/fep-v0.2-proof-envelope.schema.json");

// Register every schema by its declared $id before compiling dependent schemas.
ajv.addSchema(recordSchema);
ajv.addSchema(v02RecordSchema);
ajv.addSchema(jwksSchema);
ajv.addSchema(envelopeSchema);

const validateRecord = ajv.compile(recordSchema);
const validateV02Record = ajv.compile(v02RecordSchema);
const validateJwks = ajv.compile(jwksSchema);
const validateEnvelope = ajv.compile(envelopeSchema);

function assertJwksSemantics(jwks) {
  if (!Array.isArray(jwks.keys)) throw new Error("JWKS keys must be an array");
  const kids = new Set();
  for (const [index, key] of jwks.keys.entries()) {
    if (kids.has(key.kid)) throw new Error(`JWKS contains duplicate kid: ${key.kid}`);
    kids.add(key.kid);

    const notBefore = Date.parse(key.fep_not_before);
    const notAfter = Date.parse(key.fep_not_after);
    if (!Number.isFinite(notBefore) || !Number.isFinite(notAfter) || notBefore >= notAfter) {
      throw new Error(`JWKS key ${index} has an invalid validity interval`);
    }

    const revoked = key.fep_status === "revoked";
    if (revoked !== Object.hasOwn(key, "fep_revoked_at")) {
      throw new Error(`JWKS key ${index} has inconsistent revocation metadata`);
    }
    if (revoked && !Number.isFinite(Date.parse(key.fep_revoked_at))) {
      throw new Error(`JWKS key ${index} has an invalid revocation timestamp`);
    }

    if (typeof key.x !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(key.x)) {
      throw new Error(`JWKS key ${index} has invalid Ed25519 public-key encoding`);
    }
    const decoded = Buffer.from(key.x, "base64url");
    if (decoded.length !== 32 || decoded.toString("base64url") !== key.x) {
      throw new Error(`JWKS key ${index} has non-canonical Ed25519 public-key encoding`);
    }
  }
}

function expectJwksSemanticFailure(name, jwks) {
  try {
    assertJwksSemantics(jwks);
  } catch {
    return;
  }
  throw new Error(`JWKS semantic negative case unexpectedly passed: ${name}`);
}

const cases = [
  ["Humanity Record 0.1 base", validateRecord, readJson("docs/protocols/examples/v0.2/record.json")],
  ["FEP 0.2 signed Humanity Record overlay", validateV02Record, readJson("docs/protocols/examples/v0.2/record.json")],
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

const jwksFixture = readJson("docs/protocols/examples/v0.2/jwks.json");
assertJwksSemantics(jwksFixture);
console.log("PASS: JWKS key IDs are unique and lifecycle metadata is coherent");

const duplicateKid = structuredClone(jwksFixture);
duplicateKid.keys.push({ ...duplicateKid.keys[0] });
expectJwksSemanticFailure("duplicate kid", duplicateKid);

const reversedInterval = structuredClone(jwksFixture);
reversedInterval.keys[0].fep_not_after = "2026-10-31T23:59:59Z";
expectJwksSemanticFailure("reversed validity interval", reversedInterval);

const inconsistentRevocation = structuredClone(jwksFixture);
inconsistentRevocation.keys[0].fep_status = "revoked";
expectJwksSemanticFailure("revoked status without timestamp", inconsistentRevocation);

const malformedPublicKey = structuredClone(jwksFixture);
malformedPublicKey.keys[0].x = malformedPublicKey.keys[0].x.slice(0, 42) + "B";
expectJwksSemanticFailure("non-canonical public key", malformedPublicKey);
console.log("PASS: duplicate kid, reversed dates, inconsistent revocation and non-canonical key are rejected");
const openapiPath = "docs/protocols/openapi-v0.2-draft.yaml";
const spec = YAML.parse(fs.readFileSync(path.join(root, openapiPath), "utf8"));
if (spec.openapi !== "3.1.0") throw new Error("OpenAPI document must declare 3.1.0");
if (!spec.paths || Object.keys(spec.paths).length !== 4) throw new Error("Unexpected OpenAPI path set");
for (const [route, pathItem] of Object.entries(spec.paths)) {
  if (!pathItem.get?.responses || !pathItem.get.operationId) throw new Error(`Incomplete GET operation: ${route}`);
}
const externalDocuments = new Map();
function resolveOpenApiRef(ref) {
  if (ref.startsWith("#/")) {
    let value = spec;
    for (const token of ref.slice(2).split("/").map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"))) {
      if (value === null || typeof value !== "object" || !Object.hasOwn(value, token)) {
        throw new Error(`Unresolved OpenAPI local reference: ${ref}`);
      }
      value = value[token];
    }
    return value;
  }
  const [fileRef, fragment] = ref.split("#", 2);
  const target = path.resolve(root, path.dirname(openapiPath), fileRef);
  if (!fs.existsSync(target)) throw new Error(`Unresolved OpenAPI external reference: ${ref}`);
  if (!externalDocuments.has(target)) {
    externalDocuments.set(target, JSON.parse(fs.readFileSync(target, "utf8")));
  }
  let value = externalDocuments.get(target);
  if (fragment) {
    if (!fragment.startsWith("/")) throw new Error(`Unsupported OpenAPI reference fragment: ${ref}`);
    for (const token of fragment.slice(1).split("/").map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"))) {
      if (value === null || typeof value !== "object" || !Object.hasOwn(value, token)) {
        throw new Error(`Unresolved OpenAPI external fragment: ${ref}`);
      }
      value = value[token];
    }
  }
  return value;
}

function walkRefs(value, location = "root") {
  if (Array.isArray(value)) {
    value.forEach((item, index) => walkRefs(item, `${location}[${index}]`));
  } else if (value && typeof value === "object") {
    if (typeof value.$ref === "string") resolveOpenApiRef(value.$ref);
    for (const [key, child] of Object.entries(value)) walkRefs(child, `${location}.${key}`);
  }
}
walkRefs(spec);

const requiredRecordErrors = ["400", "404", "406", "410", "413", "429", "500", "503"];
for (const route of ["/federation/v2/records", "/federation/v2/records/{record_key}"]) {
  const responses = spec.paths[route]?.get?.responses ?? {};
  for (const status of requiredRecordErrors) {
    if (!responses[status]) throw new Error(`Missing normative HTTP ${status} response for ${route}`);
    const schemaRef = responses[status].content?.["application/json"]?.schema?.$ref;
    if (schemaRef !== "#/components/schemas/ErrorEnvelope") {
      throw new Error(`HTTP ${status} for ${route} must reference ErrorEnvelope`);
    }
  }
}
console.log("PASS: all OpenAPI local and external schema references resolve");
console.log("PASS: record endpoints document every normative error status with ErrorEnvelope");
console.log("PASS: OpenAPI YAML parses and required 3.1.0 GET operations are present");
