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
const openapiPath = "docs/protocols/openapi-v0.2-draft.yaml";
const spec = YAML.parse(fs.readFileSync(path.join(root, openapiPath), "utf8"));
if (spec.openapi !== "3.1.0") throw new Error("OpenAPI document must declare 3.1.0");
if (!spec.paths || Object.keys(spec.paths).length !== 4) throw new Error("Unexpected OpenAPI path set");
for (const [route, pathItem] of Object.entries(spec.paths)) {
  if (!pathItem.get?.responses || !pathItem.get.operationId) throw new Error(`Incomplete GET operation: ${route}`);
}
for (const ref of [
  "../schemas/fep-v0.2-jwks.schema.json",
  "../schemas/fep-v0.2-humanity-record.schema.json",
  "../schemas/fep-v0.2-proof-envelope.schema.json"
]) {
  const target = path.resolve(root, path.dirname(openapiPath), ref);
  if (!fs.existsSync(target)) throw new Error(`Unresolved OpenAPI reference: ${ref}`);
  JSON.parse(fs.readFileSync(target, "utf8"));
}
console.log("PASS: OpenAPI external schema references resolve to valid JSON");
console.log("PASS: OpenAPI YAML parses and required 3.1.0 GET operations are present");
