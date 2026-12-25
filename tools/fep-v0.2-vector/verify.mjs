import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import canonicalize from 'canonicalize';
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

const canonicalRecord = canonicalize(record);
assert.equal(typeof canonicalRecord, 'string');
const digest = createHash('sha256')
  .update(Buffer.from(canonicalRecord, 'utf8'))
  .digest('base64url');
assert.equal(digest, expectedDigest, 'JCS/SHA-256 digest differs from published vector');

const [protectedPart, payloadPart, signaturePart] = expectedJws.split('.');
assert.equal(expectedJws.split('.').length, 3, 'JWS must have exactly three compact segments');
function parseJsonRejectDuplicateMembers(source) {
  let i = 0;
  const ws = () => { while (/[\t\n\r ]/.test(source[i] ?? '')) i++; };
  const fail = (message) => { throw new SyntaxError(message + ' at offset ' + i); };
  const string = () => {
    const start = i;
    if (source[i++] !== '"') fail('Expected string');
    while (i < source.length) {
      const c = source[i++];
      if (c === '"') return JSON.parse(source.slice(start, i));
      if (c === '\\') { if (i >= source.length) fail('Incomplete escape'); i++; }
      else if (c.charCodeAt(0) < 0x20) fail('Unescaped control character');
    }
    fail('Unterminated string');
  };
  const value = () => {
    ws();
    if (source[i] === '"') return string();
    if (source[i] === '{') {
      i++; ws(); const out = Object.create(null); const keys = new Set();
      if (source[i] === '}') { i++; return out; }
      while (true) {
        ws(); if (source[i] !== '"') fail('Expected object member name');
        const key = string();
        if (keys.has(key)) fail('Duplicate object member: ' + key);
        keys.add(key); ws(); if (source[i++] !== ':') fail('Expected colon');
        out[key] = value(); ws();
        if (source[i] === '}') { i++; return out; }
        if (source[i++] !== ',') fail('Expected comma');
      }
    }
    if (source[i] === '[') {
      i++; ws(); const out = [];
      if (source[i] === ']') { i++; return out; }
      while (true) {
        out.push(value()); ws();
        if (source[i] === ']') { i++; return out; }
        if (source[i++] !== ',') fail('Expected comma');
      }
    }
    const start = i;
    while (i < source.length && !/[\s,\]}]/.test(source[i])) i++;
    if (start === i) fail('Expected value');
    try { return JSON.parse(source.slice(start, i)); } catch { fail('Invalid JSON value'); }
  };
  const out = value(); ws();
  if (i !== source.length) fail('Trailing content');
  return out;
}
function decodeBase64UrlJson(segment, label) {
  assert.match(segment, /^[A-Za-z0-9_-]+$/, label + ' must use unpadded base64url');
  const decoded = Buffer.from(segment, 'base64url');
  assert.equal(decoded.toString('base64url'), segment, label + ' must use canonical base64url');
  return parseJsonRejectDuplicateMembers(decoded.toString('utf8'));
}
const rawHeader = decodeBase64UrlJson(protectedPart, 'protected header');
const claims = decodeBase64UrlJson(payloadPart, 'payload');

function validateEd25519VerificationJwk(candidate) {
  assert.equal(candidate?.kty, 'OKP', 'verification key type must be OKP');
  assert.equal(candidate?.crv, 'Ed25519', 'verification key curve must be Ed25519');
  assert.equal(candidate?.alg, 'EdDSA', 'verification key algorithm must be EdDSA');
  assert.equal(candidate?.use, 'sig', 'verification key use must be sig');
  assert.match(candidate?.kid ?? '', /^[A-Za-z0-9._-]{1,128}$/, 'verification key must have a valid kid');
  assert.match(candidate?.x ?? '', /^[A-Za-z0-9_-]{43}$/, 'Ed25519 public key material must be present as base64url');
  return candidate;
}
const publicKey = await importJWK(validateEd25519VerificationJwk(jwk), 'EdDSA');

// Reject incompatible key metadata before handing material to the JOSE library.
for (const [label, invalidJwk] of [
  ['wrong key type', { ...jwk, kty: 'EC', crv: 'P-256' }],
  ['wrong curve', { ...jwk, crv: 'X25519' }],
  ['wrong algorithm', { ...jwk, alg: 'ES256' }],
  ['wrong use', { ...jwk, use: 'enc' }],
  ['missing key material', { ...jwk, x: undefined }]
]) {
  assert.throws(
    () => validateEd25519VerificationJwk(invalidJwk),
    undefined,
    label + ' must be rejected by the FEP key-profile validator'
  );
}
const { payload, protectedHeader } = await compactVerify(expectedJws, publicKey, {
  algorithms: ['EdDSA']
});

assert.deepEqual(protectedHeader, { ...rawHeader });
assert.deepEqual(protectedHeader, {
  alg: 'EdDSA',
  kid: 'participant-a-test-key-1',
  typ: 'ASTER-FEP-RECORD-PROOF'
});

assert.deepEqual(parseJsonRejectDuplicateMembers(new TextDecoder().decode(payload)), claims);
assert.equal(claims.iss, 'https://participant-a.example');
assert.equal(claims.sub, record.id);
assert.equal(claims.publisher_id, record.publisher.id);
assert.equal(claims.revision, record.revision);
assert.equal(claims.record_digest, digest);
assert.equal(claims.protocol, 'aster-fep');
assert.equal(claims.protocol_version, '0.2');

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

const alteredPayload = Buffer.from(JSON.stringify({ ...claims, publisher_id: 'https://attacker.example' })).toString('base64url');
const alteredToken = `${protectedPart}.${alteredPayload}.${signaturePart}`;
await assert.rejects(
  compactVerify(alteredToken, publicKey, { algorithms: ['EdDSA'] }),
  'an altered JWS payload must fail signature verification'
);

const alteredHeader = Buffer.from(JSON.stringify({ ...rawHeader, kid: 'attacker-key' })).toString('base64url');
await assert.rejects(compactVerify(alteredHeader + '.' + payloadPart + '.' + signaturePart, publicKey, { algorithms: ['EdDSA'] }));
const alteredSignature = (signaturePart.startsWith('A') ? 'B' : 'A') + signaturePart.slice(1);
await assert.rejects(compactVerify(protectedPart + '.' + payloadPart + '.' + alteredSignature, publicKey, { algorithms: ['EdDSA'] }));
const unsupportedHeader = Buffer.from(JSON.stringify({ ...rawHeader, alg: 'none' })).toString('base64url');
await assert.rejects(compactVerify(unsupportedHeader + '.' + payloadPart + '.' + signaturePart, publicKey, { algorithms: ['EdDSA'] }));
for (const malformed of ['one.two', 'one.two.three.four', '!.two.three', protectedPart + '.!. ' + signaturePart]) {
  await assert.rejects(compactVerify(malformed, publicKey, { algorithms: ['EdDSA'] }));
}
assert.throws(() => parseJsonRejectDuplicateMembers('{"alg":"EdDSA","alg":"none"}'), /Duplicate object member/);
assert.throws(() => parseJsonRejectDuplicateMembers('{"outer":{"kid":"a","kid":"b"}}'), /Duplicate object member/);
assert.throws(() => decodeBase64UrlJson('a+b/c=', 'test segment'), /unpadded base64url/);

const tampered = { ...record, summary: 'Modified after signing.' };
const tamperedDigest = createHash('sha256')
  .update(Buffer.from(canonicalize(tampered), 'utf8'))
  .digest('base64url');
assert.notEqual(tamperedDigest, claims.record_digest, 'tampering must change the digest');

console.log('PASS: independent Node JCS digest matches the published vector');
console.log('PASS: jose compactVerify accepts the Ed25519 JWS');
console.log('PASS: issuer, publisher, subject, revision and digest bindings match');
console.log('PASS: modified record content produces a different digest');
console.log('PASS: a different public key is rejected');
console.log('PASS: wrong key type, curve, algorithm, use and missing key material are rejected by the FEP key-profile validator');
console.log('PASS: an altered JWS payload is rejected');
console.log('PASS: altered header and signature are rejected');
console.log('PASS: malformed compact JWS and unsupported algorithm are rejected');
console.log('PASS: duplicate JSON member names and invalid base64url are rejected');
