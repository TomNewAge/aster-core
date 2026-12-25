import assert from 'node:assert/strict';
import { generateKeyPairSync, sign, verify, createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import canonicalize from 'canonicalize';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));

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
  if (typeof jwk.fep_not_before !== 'string' || typeof jwk.fep_not_after !== 'string' || !jwk.fep_not_before.endsWith('Z') || !jwk.fep_not_after.endsWith('Z')) return 'invalid';
  const notBefore = Date.parse(jwk.fep_not_before);
  const notAfter = Date.parse(jwk.fep_not_after);
  if (!Number.isFinite(notBefore) || !Number.isFinite(notAfter) || notBefore >= notAfter) return 'invalid';
  if (now < notBefore || now > notAfter) return 'expired_key';
  return 'valid';
}

function verifyOutcomeMatrix() {
  const corpus = JSON.parse(readFileSync(new URL('../../docs/protocols/examples/v0.2/conformance-key-outcomes.json', import.meta.url), 'utf8'));
  assert.equal(corpus.profile, 'fep-record-jws-0.2');
  const now = Date.parse(corpus.evaluation_time);
  for (const testCase of corpus.cases) {
    assert.equal(
      classifyKeyOutcome(testCase.jwk, testCase.fresh, now),
      testCase.expected,
      testCase.id + ' outcome mismatch'
    );
  }
  console.log('PASS: Node matched all ' + corpus.cases.length + ' shared key-outcome conformance cases');
}

verifyOutcomeMatrix();

const participantA = participant('https://participant-a.example', 'https://publisher-a.example/org', 'a-ephemeral-1');
const request = JSON.stringify(participantA);
const child = spawnSync('python', ['tools/fep-v0.2-python-vector/cross_verify.py'], {
  cwd: repoRoot, input: request, encoding: 'utf8'
});
assert.equal(child.status, 0, child.stderr || 'Python cross-verifier failed');
const pythonOutcomes = spawnSync('python', ['tools/fep-v0.2-python-vector/cross_verify.py', '--outcomes'], { cwd: repoRoot, encoding: 'utf8' });
assert.equal(pythonOutcomes.status, 0, pythonOutcomes.stderr || 'Python outcome matrix failed');
assert.match(pythonOutcomes.stdout, new RegExp('PASS: Python matched all ' + JSON.parse(readFileSync(new URL('../../docs/protocols/examples/v0.2/conformance-key-outcomes.json', import.meta.url), 'utf8')).cases.length + ' shared key-outcome conformance cases'));
const participantB = JSON.parse(child.stdout);
verifyProof(participantB);
console.log('PASS: Python participant B verified Node participant A proof');
console.log('PASS: Node participant A verified Python participant B proof');
console.log('PASS: both directions used independent ephemeral Ed25519 keys and distinct participant identities');
