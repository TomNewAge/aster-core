import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const fixturePaths = [
  'docs/protocols/examples/v0.2/conformance-key-outcomes.json',
  'docs/protocols/examples/v0.2/conformance-proof-bindings.json',
  'docs/protocols/examples/v0.2/conformance-encoding.json',
  'docs/protocols/examples/v0.2/conformance-jcs.json'
];
const fixtures = fixturePaths.map((path) => {
  const bytes = readFileSync(resolve(root, path));
  return {
    path,
    sha256: createHash('sha256').update(bytes).digest('hex')
  };
});
const cases = fixturePaths.flatMap((path) => {
  const corpus = JSON.parse(readFileSync(resolve(root, path), 'utf8'));
  return corpus.cases.map((testCase) => ({
    case_id: testCase.id,
    expected: testCase.expected,
    actual: 'not_run',
    status: 'not_run',
    detail: 'Inventory entry only; this report generator does not execute test cases.'
  }));
});
const report = {
  profile: 'fep-record-jws-0.2',
  implementation: {
    name: 'FEP 0.2 conformance inventory',
    version: '0.1.0',
    runtime: `Node.js ${process.version}`
  },
  environment: {
    os: process.platform,
    architecture: process.arch,
    executed_at: new Date().toISOString(),
    dependencies: {}
  },
  fixtures,
  results: cases,
  summary: {
    total: cases.length,
    passed: 0,
    failed: 0,
    not_run: cases.length
  },
  runner_output: 'Inventory generated. Execution evidence must be supplied by an actual verifier.'
};
const output = process.argv[2];
const json = JSON.stringify(report, null, 2) + '\\n';
if (output) {
  writeFileSync(resolve(output), json, { flag: 'w' });
} else {
  process.stdout.write(json);
}
