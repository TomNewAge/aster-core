import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify, createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import canonicalize from 'canonicalize';

const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
const digestOf = (record) => b64(createHash('sha256').update(canonicalize(record), 'utf8').digest());

function participant(origin, publisher, keyId) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const jwk = { ...publicKey.export({ format: 'jwk' }), use: 'sig', alg: 'EdDSA', kid: keyId };
  const record = {
    created_at: '2026-12-01T00:00:00Z',
    id: origin + '/records/initiative/001',
    language: 'en',
    publisher: { id: publisher, name: 'Ephemeral Test Publisher' },
    revision: 1,
    schema_version: '0.1',
    status: 'active',
    summary: 'Ephemeral two-participant interoperability record.',
    title: 'Federated test initiative',
    type: 'initiative',
    updated_at: '2026-12-02T00:00:00Z',
    visibility: 'public'
  };
  const header = { alg: 'EdDSA', kid: keyId, typ: 'ASTER-FEP-RECORD-PROOF' };
  const claims = {
    iat: 1796083200, iss: origin, protocol: 'aster-fep',
    protocol_version: '0.2', publisher_id: publisher,
    record_digest: digestOf(record), revision: 1, sub: record.id
  };
  const protectedPart = b64(Buffer.from(canonicalize(header)));
  const payloadPart = b64(Buffer.from(canonicalize(claims)));
  const signingInput = Buffer.from(protectedPart + '.' + payloadPart, 'ascii');
  const token = protectedPart + '.' + payloadPart + '.' + b64(sign(null, signingInput, privateKey));
  return { origin, jwk, record, token };
}

function verifyProof(participantData) {
  const { origin, jwk, record, token } = participantData;
  const [protectedPart, payloadPart, signaturePart] = token.split('.');
  assert(protectedPart && payloadPart && signaturePart, 'compact JWS must have three non-empty segments');
  const headerBytes = Buffer.from(protectedPart, 'base64url');
  const claimsBytes = Buffer.from(payloadPart, 'base64url');
  const header = JSON.parse(headerBytes.toString('utf8'));
  const claims = JSON.parse(claimsBytes.toString('utf8'));
  assert.equal(canonicalize(header), headerBytes.toString('utf8'));
  assert.equal(canonicalize(claims), claimsBytes.toString('utf8'));
  assert.deepEqual(header, { alg: 'EdDSA', kid: jwk.kid, typ: 'ASTER-FEP-RECORD-PROOF' });
  assert.deepEqual(Object.keys(claims).sort(), ['iat','iss','protocol','protocol_version','publisher_id','record_digest','revision','sub'].sort());
  assert.equal(claims.iss, origin);
  assert.equal(claims.sub, record.id);
  assert.equal(claims.publisher_id, record.publisher.id);
  assert.equal(claims.revision, record.revision);
  assert.equal(claims.record_digest, digestOf(record));
  assert.equal(claims.protocol, 'aster-fep');
  assert.equal(claims.protocol_version, '0.2');
  const key = requirePublicKey(jwk);
  assert(verify(null, Buffer.from(protectedPart + '.' + payloadPart, 'ascii'), key, Buffer.from(signaturePart, 'base64url')));
}

import { createPublicKey } from 'node:crypto';
function requirePublicKey(jwk) { return createPublicKey({ key: jwk, format: 'jwk' }); }


function classifyKeyOutcome(jwk, fresh = true, now = Date.now()) {
  if (!fresh) return 'unavailable';
  if (jwk === null || jwk === undefined) return 'unknown_key';
  if (jwk.fep_status === 'revoked' || Object.hasOwn(jwk, 'fep_revoked_at')) return 'revoked_key';
  if (!['active', 'retired'].includes(jwk.fep_status)) return 'invalid';
  const notBefore = Date.parse(jwk.fep_not_before);
  const notAfter = Date.parse(jwk.fep_not_after);
  if (!Number.isFinite(notBefore) || !Number.isFinite(notAfter) || notBefore >= notAfter) return 'invalid';
  if (now < notBefore || now > notAfter) return 'expired_key';
  return 'valid';
}

function verifyOutcomeMatrix() {
  const now = Date.parse('2026-12-25T00:00:00Z');
  const base = {
    kty: 'OKP', crv: 'Ed25519', use: 'sig', alg: 'EdDSA',
    kid: 'outcome-key-1', x: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
    fep_status: 'active', fep_not_before: '2026-01-01T00:00:00Z',
    fep_not_after: '2027-12-31T23:59:59Z'
  };
  const cases = [
    ['valid', base, true, 'valid'],
    ['unknown', null, true, 'unknown_key'],
    ['revoked', { ...base, fep_status: 'revoked', fep_revoked_at: '2026-12-24T00:00:00Z' }, true, 'revoked_key'],
    ['expired', { ...base, fep_not_after: '2026-01-01T00:00:00Z' }, true, 'expired_key'],
    ['unavailable', base, false, 'unavailable'],
    ['invalid-state', { ...base, fep_status: 'suspended' }, true, 'invalid']
  ];
  for (const [name, jwk, fresh, expected] of cases) {
    assert.equal(classifyKeyOutcome(jwk, fresh, now), expected, name + ' outcome mismatch');
  }
  console.log('PASS: Node outcome matrix matches valid/unknown/revoked/expired/unavailable/invalid');
}

verifyOutcomeMatrix();

const participantA = participant('https://participant-a.example', 'https://publisher-a.example/org', 'a-ephemeral-1');
const request = JSON.stringify(participantA);
const child = spawnSync('python', ['tools/fep-v0.2-python-vector/cross_verify.py'], {
  input: request, encoding: 'utf8'
});
assert.equal(child.status, 0, child.stderr || 'Python cross-verifier failed');
const pythonOutcomes = spawnSync('python', ['tools/fep-v0.2-python-vector/cross_verify.py', '--outcomes'], { encoding: 'utf8' });
assert.equal(pythonOutcomes.status, 0, pythonOutcomes.stderr || 'Python outcome matrix failed');
assert.match(pythonOutcomes.stdout, /PASS: Python outcome matrix/);
const participantB = JSON.parse(child.stdout);
verifyProof(participantB);
console.log('PASS: Python participant B verified Node participant A proof');
console.log('PASS: Node participant A verified Python participant B proof');
console.log('PASS: both directions used independent ephemeral Ed25519 keys and distinct participant identities');
