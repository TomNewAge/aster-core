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

const publicKey = await importJWK(jwk, 'EdDSA');
const { payload, protectedHeader } = await compactVerify(expectedJws, publicKey, {
  algorithms: ['EdDSA']
});

assert.deepEqual(protectedHeader, {
  alg: 'EdDSA',
  kid: 'participant-a-test-key-1',
  typ: 'ASTER-FEP-RECORD-PROOF'
});

const claims = JSON.parse(new TextDecoder().decode(payload));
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

const [protectedPart, payloadPart, signaturePart] = expectedJws.split('.');
const alteredPayload = Buffer.from(JSON.stringify({ ...claims, publisher_id: 'https://attacker.example' })).toString('base64url');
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
console.log('PASS: issuer, publisher, subject, revision and digest bindings match');
console.log('PASS: modified record content produces a different digest');
console.log('PASS: a different public key is rejected');
console.log('PASS: an altered JWS payload is rejected');
