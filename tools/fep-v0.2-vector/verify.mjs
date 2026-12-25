import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';
import { readFileSync } from 'node:fs';
import { importJWK, compactVerify } from 'jose';

const record = {
  created_at: '2026-12-01T00:00:00Z',
  id: 'https://participant-a.example/records/initiative/001',
  language: 'en',
  publisher: {
    id: 'https://publisher.example/organisation',
    name: 'Synthetic Publisher'
  },
  revision: 1,
  schema_version: '0.1',
  status: 'active',
  summary: 'Synthetic FEP 0.2 interoperability fixture.',
  title: 'Example initiative',
  type: 'initiative',
  updated_at: '2026-12-02T00:00:00Z',
  visibility: 'public'
};

const expectedDigest = 'NbkCeHQzqj_ieM2vmMhCglFBTSC9g6YvCaTwCZUgvuQ';
const expectedJws = 'eyJhbGciOiJFZERTQSIsImtpZCI6InBhcnRpY2lwYW50LWEtdGVzdC1rZXktMSIsInR5cCI6IkFTVEVSLUZFUC1SRUNPUkQtUFJPT0YifQ.eyJpYXQiOjE3OTYwODMyMDAsImlzcyI6Imh0dHBzOi8vcGFydGljaXBhbnQtYS5leGFtcGxlIiwicHJvdG9jb2wiOiJhc3Rlci1mZXAiLCJwcm90b2NvbF92ZXJzaW9uIjoiMC4yIiwicHVibGlzaGVyX2lkIjoiaHR0cHM6Ly9wdWJsaXNoZXIuZXhhbXBsZS9vcmdhbmlzYXRpb24iLCJyZWNvcmRfZGlnZXN0IjoiTmJrQ2VIUXpxal9pZU0ydm1NaENnbEZCVFNDOWc2WXZDYVR3Q1pVZ3Z1USIsInJldmlzaW9uIjoxLCJzdWIiOiJodHRwczovL3BhcnRpY2lwYW50LWEuZXhhbXBsZS9yZWNvcmRzL2luaXRpYXRpdmUvMDAxIn0.fnM0m-4YszNFMkAb0ionqkdb64y77sZfLXLzaWAaMrtaeiHPlus4Q8j3AUVBND9kMQNAxyMyPclNqqulr_ehCA';

const jwk = {
  kty: 'OKP',
  crv: 'Ed25519',
  use: 'sig',
  alg: 'EdDSA',
  kid: 'participant-a-test-key-1',
  x: 'A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg'
};

assert.equal(Number.isSafeInteger(record.revision) && record.revision > 0, true, 'revision must be a positive safe integer');

const canonicalRecord = canonicalize(record);
assert.equal(typeof canonicalRecord, 'string');
const digest = createHash('sha256')
  .update(Buffer.from(canonicalRecord, 'utf8'))
  .digest('base64url');
assert.equal(digest, expectedDigest, 'JCS/SHA-256 digest differs from published vector');

const publicKey = await importJWK(jwk, 'EdDSA');
const { payload, protectedHeader } = await compactVerify(expectedJws, publicKey, {
  algorithms: ['EdDSA']
});
assert.deepEqual(protectedHeader, {
  alg: 'EdDSA',
  kid: 'participant-a-test-key-1',
  typ: 'ASTER-FEP-RECORD-PROOF'
});

const payloadText = new TextDecoder('utf-8', { fatal: true }).decode(payload);
const claims = JSON.parse(payloadText);
assert.equal(canonicalize(claims), payloadText, 'JWS claims must use RFC 8785 canonical JSON');
const requiredClaimNames = [
  'iat', 'iss', 'protocol', 'protocol_version',
  'publisher_id', 'record_digest', 'revision', 'sub'
].sort();
assert.deepEqual(Object.keys(claims).sort(), requiredClaimNames, 'claims must contain exactly the required members');
assert.equal(Number.isSafeInteger(claims.iat), true, 'iat must be a whole safe integer');
assert.equal(claims.iss, 'https://participant-a.example');
assert.equal(claims.sub, record.id);
assert.equal(claims.publisher_id, record.publisher.id);
assert.equal(claims.revision, record.revision);
assert.equal(claims.record_digest, digest);
assert.equal(claims.protocol, 'aster-fep');
assert.equal(claims.protocol_version, '0.2');

const assertBindings = (candidate, header = protectedHeader) => {
  assert.equal(header.kid, jwk.kid, 'kid must select the expected participant key');
  assert.deepEqual(header, {
    alg: 'EdDSA',
    kid: jwk.kid,
    typ: 'ASTER-FEP-RECORD-PROOF'
  }, 'protected header must contain exactly the permitted members');
  assert.deepEqual(Object.keys(candidate).sort(), requiredClaimNames, 'claims must contain exactly the permitted members');
  assert.equal(Number.isSafeInteger(candidate.iat), true, 'iat must be a whole safe integer');
  assert.equal(candidate.iss, 'https://participant-a.example', 'issuer binding mismatch');
  assert.equal(candidate.sub, record.id, 'subject binding mismatch');
  assert.equal(candidate.publisher_id, record.publisher.id, 'publisher binding mismatch');
  assert.equal(Number.isSafeInteger(candidate.revision) && candidate.revision > 0, true, 'revision must be a positive safe integer');
  assert.equal(candidate.revision, record.revision, 'revision binding mismatch');
  assert.equal(candidate.record_digest, digest, 'record digest binding mismatch');
  assert.equal(candidate.protocol, 'aster-fep');
  assert.equal(candidate.protocol_version, '0.2');
};

assertBindings(claims);

const bindingCorpus = JSON.parse(readFileSync(new URL('../../docs/protocols/examples/v0.2/conformance-proof-bindings.json', import.meta.url), 'utf8'));
assert.equal(bindingCorpus.profile, 'fep-record-jws-0.2');
for (const testCase of bindingCorpus.cases) {
  const candidateClaims = { ...claims };
  const candidateHeader = { ...protectedHeader };
  const target = testCase.target === 'claims' ? candidateClaims : candidateHeader;
  if (testCase.value === null) delete target[testCase.member];
  else target[testCase.member] = testCase.value;
  assert.throws(
    () => assertBindings(candidateClaims, candidateHeader),
    undefined,
    testCase.id + ' must be rejected'
  );
}
console.log('PASS: Node rejected all ' + bindingCorpus.cases.length + ' shared proof-binding negative cases');

assert.throws(() => assertBindings({ ...claims, iss: 'https://attacker.example' }), /issuer binding mismatch/);
assert.throws(() => assertBindings({ ...claims, sub: 'https://attacker.example/record' }), /subject binding mismatch/);
assert.throws(() => assertBindings({ ...claims, publisher_id: 'https://attacker.example/publisher' }), /publisher binding mismatch/);
assert.throws(() => assertBindings({ ...claims, revision: 2 }), /revision binding mismatch/);
assert.throws(() => assertBindings({ ...claims, revision: 2 ** 53 }), /revision must be a positive safe integer/);
assert.throws(() => assertBindings({ ...claims, record_digest: 'wrong-digest' }), /record digest binding mismatch/);
assert.throws(() => assertBindings({ ...claims, unknown_claim: 'not-allowed' }), /claims must contain exactly/);
assert.throws(() => assertBindings({ ...claims, iat: true }), /iat must be a whole safe integer/);
assert.throws(() => assertBindings(claims, { ...protectedHeader, kid: 'unknown-key' }), /kid must select/);
assert.throws(() => assertBindings(claims, { ...protectedHeader, extra: 'not-allowed' }), /protected header must contain exactly/);

const wrongKey = await importJWK({
  kty: 'OKP',
  crv: 'Ed25519',
  use: 'sig',
  alg: 'EdDSA',
  kid: 'different-test-key',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo'
}, 'EdDSA');
await assert.rejects(
  compactVerify(expectedJws, wrongKey, { algorithms: ['EdDSA'] }),
  'a different public key must not verify the signature'
);

const [protectedPart, payloadPart, signaturePart] = expectedJws.split('.');
const alteredPayload = Buffer.from(JSON.stringify({
  ...claims,
  publisher_id: 'https://attacker.example'
})).toString('base64url');
const alteredToken = `${protectedPart}.${alteredPayload}.${signaturePart}`;
await assert.rejects(
  compactVerify(alteredToken, publicKey, { algorithms: ['EdDSA'] }),
  'an altered JWS payload must fail signature verification'
);

const tampered = { ...record, summary: 'Modified after signing.' };
const tamperedDigest = createHash('sha256')
  .update(Buffer.from(canonicalize(tampered), 'utf8'))
  .digest('base64url');
assert.notEqual(tamperedDigest, claims.record_digest, 'tampering must change the digest');

console.log('PASS: independent Node JCS digest matches the published vector');
console.log('PASS: jose compactVerify accepts the Ed25519 JWS');
console.log('PASS: JWS claims are canonical and contain exactly the required members');
console.log('PASS: issuer, publisher, subject, revision and digest bindings match');
console.log('PASS: wrong issuer, subject, publisher, revision, digest and kid bindings are rejected');
console.log('PASS: unexpected protected-header members are rejected');
console.log('PASS: modified record content produces a different digest');
console.log('PASS: a different public key is rejected');
console.log('PASS: an altered JWS payload is rejected');


function assertUnicodeScalarString(value) {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xD800 && code <= 0xDBFF) {
      const next = value.charCodeAt(i + 1);
      if (!(next >= 0xDC00 && next <= 0xDFFF)) throw new Error('unpaired high surrogate');
      i++;
    } else if (code >= 0xDC00 && code <= 0xDFFF) {
      throw new Error('unpaired low surrogate');
    }
  }
}

function parseStrictJson(source) {
  let index = 0;
  const whitespace = () => { while (index < source.length && /\s/.test(source[index])) index++; };
  function stringToken() {
    const start = index;
    if (source[index++] !== '"') throw new Error('expected JSON string');
    while (index < source.length) {
      const ch = source[index++];
      if (ch === '"') { const decoded = JSON.parse(source.slice(start, index)); assertUnicodeScalarString(decoded); return decoded; }
      if (ch === '\\') index++;
      else if (ch.charCodeAt(0) < 0x20) throw new Error('invalid JSON string');
    }
    throw new Error('unterminated JSON string');
  }
  function value() {
    whitespace();
    const ch = source[index];
    if (ch === '{') {
      index++; whitespace();
      const keys = new Set();
      if (source[index] === '}') { index++; return; }
      while (true) {
        whitespace();
        const key = stringToken();
        if (keys.has(key)) throw new Error('duplicate JSON member: ' + key);
        keys.add(key); whitespace();
        if (source[index++] !== ':') throw new Error('expected colon');
        value(); whitespace();
        const sep = source[index++];
        if (sep === '}') return;
        if (sep !== ',') throw new Error('expected object separator');
      }
    }
    if (ch === '[') {
      index++; whitespace();
      if (source[index] === ']') { index++; return; }
      while (true) {
        value(); whitespace();
        const sep = source[index++];
        if (sep === ']') return;
        if (sep !== ',') throw new Error('expected array separator');
      }
    }
    if (ch === '"') { stringToken(); return; }
    const match = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(source.slice(index));
    if (!match) throw new Error('invalid JSON value');
    index += match[0].length;
  }
  value(); whitespace();
  if (index !== source.length) throw new Error('trailing JSON data');
  const parsed = JSON.parse(source);
  const assertFiniteNumbers = (value) => {
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('non-finite JSON number');
    if (Array.isArray(value)) value.forEach(assertFiniteNumbers);
    else if (value && typeof value === 'object') Object.values(value).forEach(assertFiniteNumbers);
  };
  assertFiniteNumbers(parsed);
}

const encodingCorpus = JSON.parse(readFileSync(new URL('../../docs/protocols/examples/v0.2/conformance-encoding.json', import.meta.url), 'utf8'));
assert.equal(encodingCorpus.profile, 'fep-record-jws-0.2');
function classifyEncodingCase(testCase) {
  try {
    if (testCase.kind === 'base64url') {
      if (!/^[A-Za-z0-9_-]+$/.test(testCase.value) || testCase.value.length % 4 === 1) throw new Error('invalid base64url');
      const decoded = Buffer.from(testCase.value, 'base64url');
      if (decoded.toString('base64url') !== testCase.value) throw new Error('non-canonical base64url');
    } else if (testCase.kind === 'utf8') {
      const bytes = Buffer.from(testCase.value, 'base64url');
      new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } else if (testCase.kind === 'json') {
      parseStrictJson(testCase.value);
    } else {
      throw new Error('unknown encoding case kind');
    }
    return 'valid';
  } catch {
    return 'invalid';
  }
}
for (const testCase of encodingCorpus.cases) {
  assert.equal(classifyEncodingCase(testCase), testCase.expected, testCase.id + ' encoding outcome mismatch');
}
console.log('PASS: Node matched all ' + encodingCorpus.cases.length + ' shared encoding and JSON edge cases');


const jcsCorpus = JSON.parse(readFileSync(new URL('../../docs/protocols/examples/v0.2/conformance-jcs.json', import.meta.url), 'utf8'));
assert.equal(jcsCorpus.profile, 'fep-record-jws-0.2');
for (const testCase of jcsCorpus.cases) {
  if (testCase.expected === 'invalid') {
    assert.throws(() => canonicalize(JSON.parse(testCase.input)), undefined, testCase.id + ' must be rejected');
    continue;
  }
  const canonical = canonicalize(JSON.parse(testCase.input));
  assert.equal(canonical, testCase.canonical, testCase.id + ' canonicalization mismatch');
}
console.log('PASS: Node RFC 8785 matched all ' + jcsCorpus.cases.length + ' shared canonicalization vectors');
