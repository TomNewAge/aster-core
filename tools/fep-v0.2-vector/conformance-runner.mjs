import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const fixturePaths = [
  'docs/protocols/examples/v0.2/record.json',
  'docs/protocols/examples/v0.2/jwks.json',
  'docs/protocols/examples/v0.2/proof-envelope.json',
  'docs/protocols/examples/v0.2/conformance-key-outcomes.json',
  'docs/protocols/examples/v0.2/conformance-proof-bindings.json',
  'docs/protocols/examples/v0.2/conformance-encoding.json',
  'docs/protocols/examples/v0.2/conformance-jcs.json',
  'docs/protocols/examples/v0.2/conformance-report.schema.json'
];
const fixtures = fixturePaths.map((path) => ({
  path,
  sha256: createHash('sha256').update(readFileSync(resolve(root, path))).digest('hex')
}));

const suites = [
  { case_id: 'NODE-VECTOR-01', name: 'Node published vector and binding corpus', command: 'node', args: ['tools/fep-v0.2-vector/verify.mjs'] },
  { case_id: 'PYTHON-VECTOR-01', name: 'Python published vector and binding corpus', command: 'python', args: ['tools/fep-v0.2-python-vector/verify.py'] },
  { case_id: 'GO-VECTOR-01', name: 'Go published vector and shared corpora', command: 'go', args: ['run', './tools/fep-v0.2-go-vector'] },
  { case_id: 'CROSS-RUNTIME-01', name: 'Bidirectional Node/Python participant exchange', command: 'node', args: ['tools/fep-v0.2-vector/cross-participant.mjs'] },
  { case_id: 'HTTP-FEDERATION-01', name: 'Two-origin localhost federation integration', command: 'node', args: ['tools/fep-v0.2-vector/http-federation.mjs'] }
];

const results = [];
let combinedOutput = '';
for (const suite of suites) {
  const result = spawnSync(suite.command, suite.args, {
    env: { ...process.env, ...(suite.command === 'go' ? { GO111MODULE: 'off' } : {}) },
    cwd: resolve(root, suite.cwd ?? '.'),
    encoding: 'utf8',
    timeout: 180000,
    maxBuffer: 8 * 1024 * 1024
  });
  const status = result.status === 0 && !result.error ? 'passed' : 'failed';
  const detail = [
    result.error ? result.error.message : '',
    result.stderr ?? ''
  ].filter(Boolean).join('\n').trim();
  const actual = result.error
    ? 'spawn_error: ' + result.error.message
    : result.status === 0
      ? 'exit:0'
      : 'exit:' + String(result.status);
  results.push({
    case_id: suite.case_id,
    expected: 'exit:0',
    actual,
    status,
    detail: [suite.name, detail].filter(Boolean).join(' — ')
  });
  combinedOutput += '\n## ' + suite.case_id + '\n' + (result.stdout ?? '') + (detail ? '\n' + detail : '');
}

const passed = results.filter((item) => item.status === 'passed').length;
const failed = results.filter((item) => item.status === 'failed').length;
const report = {
  profile: 'fep-record-jws-0.2',
  implementation: {
    name: 'ASTER-CORE multi-verifier conformance runner',
    version: '0.1.0',
    runtime: 'Node.js ' + process.version
  },
  environment: {
    os: process.platform,
    architecture: process.arch,
    executed_at: new Date().toISOString(),
    dependencies: {
      node: process.version,
      python: spawnSync('python', ['--version'], { encoding: 'utf8' }).stdout?.trim() || 'unknown',
      go: spawnSync('go', ['version'], { encoding: 'utf8' }).stdout?.trim() || 'unknown'
    }
  },
  fixtures,
  results,
  summary: { total: results.length, passed, failed, not_run: 0 },
  runner_output: combinedOutput.trim()
};
const outputPath = process.argv[2];
const json = JSON.stringify(report, null, 2) + '\n';
if (outputPath) writeFileSync(resolve(root, outputPath), json);
else process.stdout.write(json);
if (failed > 0) process.exitCode = 1;
