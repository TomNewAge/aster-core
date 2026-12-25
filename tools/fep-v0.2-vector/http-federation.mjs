import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify, createPublicKey } from 'node:crypto';
import { createServer } from 'node:http';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

const repoRoot = resolve(fileURLToPath(new URL('../..', import.meta.url)));
import canonicalize from 'canonicalize';

const b64 = (bytes) => Buffer.from(bytes).toString('base64url');
const digestOf = (record) => b64(createHash('sha256').update(canonicalize(record), 'utf8').digest());

function createParticipant(name, publisher, kid) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const jwk = { ...publicKey.export({ format: 'jwk' }), use: 'sig', alg: 'EdDSA', kid,
    fep_status: 'active', fep_not_before: '2026-01-01T00:00:00Z',
    fep_not_after: '2027-12-31T23:59:59Z' };
  const record = {
    created_at: '2026-12-01T00:00:00Z',
    id: 'https://' + name + '.example/records/initiative/001',
    language: 'en',
    publisher: { id: 'https://' + publisher + '.example/org', name: 'Ephemeral Test Publisher' },
    revision: 1, schema_version: '0.1', status: 'active',
    summary: 'Ephemeral HTTP federation integration record.',
    title: 'Federated test initiative', type: 'initiative',
    updated_at: '2026-12-02T00:00:00Z', visibility: 'public'
  };
  const header = { alg: 'EdDSA', kid, typ: 'ASTER-FEP-RECORD-PROOF' };
  const claims = { iat: 1796083200, iss: 'https://' + name + '.example',
    protocol: 'aster-fep', protocol_version: '0.2',
    publisher_id: record.publisher.id, record_digest: digestOf(record),
    revision: record.revision, sub: record.id };
  const protectedPart = b64(Buffer.from(canonicalize(header)));
  const payloadPart = b64(Buffer.from(canonicalize(claims)));
  const signingInput = Buffer.from(protectedPart + '.' + payloadPart, 'ascii');
  const token = protectedPart + '.' + payloadPart + '.' + b64(sign(null, signingInput, privateKey));
  return { origin: 'https://' + name + '.example', jwk, record, token };
}

function verifyProof(origin, jwk, envelope) {
  assert.equal(envelope.protocol, 'aster-fep');
  assert.equal(envelope.protocol_version, '0.2');
  assert.equal(envelope.proof.profile, 'fep-record-jws-0.2');
  const [protectedPart, payloadPart, signaturePart] = envelope.proof.jws.split('.');
  assert(protectedPart && payloadPart && signaturePart, 'compact JWS must have three segments');
  const headerBytes = Buffer.from(protectedPart, 'base64url');
  const claimsBytes = Buffer.from(payloadPart, 'base64url');
  const header = JSON.parse(headerBytes.toString('utf8'));
  const claims = JSON.parse(claimsBytes.toString('utf8'));
  assert.equal(canonicalize(header), headerBytes.toString('utf8'));
  assert.equal(canonicalize(claims), claimsBytes.toString('utf8'));
  assert.deepEqual(header, { alg: 'EdDSA', kid: jwk.kid, typ: 'ASTER-FEP-RECORD-PROOF' });
  const allowedJwkMembers = ['alg','crv','fep_not_after','fep_not_before','fep_status','kid','kty','use','x'];
  if (jwk.fep_status === 'revoked') allowedJwkMembers.push('fep_revoked_at');
  assert.deepEqual(Object.keys(jwk).sort(), allowedJwkMembers.sort(), 'JWKS key must contain exactly the permitted public members for its state');
  assert.equal(jwk.kty, 'OKP');
  assert.equal(jwk.crv, 'Ed25519');
  assert.equal(jwk.use, 'sig');
  assert.equal(jwk.alg, 'EdDSA');
  assert.match(jwk.kid, /^[A-Za-z0-9._~-]+$/);
  assert.match(jwk.x, /^[A-Za-z0-9_-]+$/);
  const publicBytes = Buffer.from(jwk.x, 'base64url');
  assert.equal(publicBytes.length, 32, 'Ed25519 public key must be exactly 32 bytes');
  assert.equal(publicBytes.toString('base64url'), jwk.x, 'JWK x must use canonical unpadded base64url');
  assert(['active', 'retired'].includes(jwk.fep_status), 'revoked or unknown key state must not verify');
  const now = Date.now();
  assert(now >= Date.parse(jwk.fep_not_before), 'key is not yet valid');
  assert(now <= Date.parse(jwk.fep_not_after), 'key validity interval has expired');
  assert.equal(jwk.fep_revoked_at, undefined, 'revoked key must not verify');
  assert.deepEqual(Object.keys(claims).sort(),
    ['iat','iss','protocol','protocol_version','publisher_id','record_digest','revision','sub'].sort());
  assert.equal(claims.iss, origin);
  assert.equal(claims.sub, envelope.record.id);
  assert.equal(claims.publisher_id, envelope.record.publisher.id);
  assert.equal(claims.revision, envelope.record.revision);
  assert.equal(claims.record_digest, digestOf(envelope.record));
  assert.equal(claims.protocol, 'aster-fep');
  assert.equal(claims.protocol_version, '0.2');
  assert(Number.isSafeInteger(claims.iat), 'iat must be a whole safe JSON integer');
  assert(verify(null, Buffer.from(protectedPart + '.' + payloadPart, 'ascii'),
    createPublicKey({ key: jwk, format: 'jwk' }), Buffer.from(signaturePart, 'base64url')));
}

function sendJson(res, status, value, headers = {}) {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', ...headers });
  res.end(JSON.stringify(value));
}

async function startParticipant(name, publisher, kid) {
  const participant = createParticipant(name, publisher, kid);
  const server = createServer((req, res) => {
    const base = 'http://' + req.headers.host;
    if (req.method !== 'GET') return sendJson(res, 405, { error: { code: 'invalid_request', message: 'GET only', request_id: 'http-test' } });
    if (req.url === '/.well-known/humanity-federation') {
      return sendJson(res, 200, { protocol: 'aster-fep',
        participant: { id: participant.origin, name: name },
        supported_protocol_versions: ['0.2'], proof_profiles: ['fep-record-jws-0.2'],
        keys_endpoint: base + '/.well-known/aster-fep-jwks.json' });
    }
    if (req.url === '/.well-known/aster-fep-jwks.json') {
      return sendJson(res, 200, { keys: [participant.jwk] }, { 'cache-control': 'public, max-age=60' });
    }
    if (req.url === '/federation/v2/records') {
      return sendJson(res, 200, { protocol: 'aster-fep', protocol_version: '0.2',
        items: [{ key: 'initiative-001', record_url: base + '/federation/v2/records/initiative-001',
          id: participant.record.id, type: 'initiative', revision: 1,
          updated_at: participant.record.updated_at, proof_profile: 'fep-record-jws-0.2' }],
        next_cursor: null });
    }
    if (req.url === '/federation/v2/records/initiative-001') {
      return sendJson(res, 200, { protocol: 'aster-fep', protocol_version: '0.2',
        record: participant.record, proof: { profile: 'fep-record-jws-0.2', jws: participant.token } });
    }
    return sendJson(res, 404, { error: { code: 'record_not_found', message: 'Not found', request_id: 'http-test' } });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  return { participant, server, base: 'http://127.0.0.1:' + address.port };
}

async function retrieveAndVerify(peer, label) {
  const discoveryResponse = await fetch(peer.base + '/.well-known/humanity-federation');
  assert.equal(discoveryResponse.status, 200);
  const discovery = await discoveryResponse.json();
  assert.equal(discovery.protocol, 'aster-fep');
  assert(discovery.supported_protocol_versions.includes('0.2'));
  assert(discovery.proof_profiles.includes('fep-record-jws-0.2'));
  const keysUrl = new URL(discovery.keys_endpoint);
  assert.equal(keysUrl.origin, peer.base, 'JWKS must be same-origin');
  const keysResponse = await fetch(keysUrl);
  assert.equal(keysResponse.status, 200);
  assert.match(keysResponse.headers.get('cache-control') || '', /max-age=([0-9]+)/);
  const maxAge = Number((keysResponse.headers.get('cache-control').match(/max-age=([0-9]+)/) || [])[1]);
  assert(maxAge <= 300, 'JWKS cache lifetime must not exceed 300 seconds');
  const jwks = await keysResponse.json();
  assert.equal(jwks.keys.length, 1);
  const listResponse = await fetch(peer.base + '/federation/v2/records');
  assert.equal(listResponse.status, 200);
  const listing = await listResponse.json();
  assert.equal(listing.protocol, 'aster-fep');
  assert.equal(listing.protocol_version, '0.2');
  assert.equal(listing.items.length, 1);
  assert.equal(listing.items[0].proof_profile, 'fep-record-jws-0.2');
  const recordUrl = new URL(listing.items[0].record_url);
  assert.equal(recordUrl.origin, peer.base);
  const recordResponse = await fetch(recordUrl);
  assert.equal(recordResponse.status, 200);
  const envelope = await recordResponse.json();
  const origin = discovery.participant.id;
  const protectedPart = envelope.proof.jws.split('.')[0];
  const proofKid = JSON.parse(Buffer.from(protectedPart, 'base64url').toString('utf8')).kid;
  const jwk = jwks.keys.find((key) => key.kid === proofKid);
  assert(jwk, 'proof kid must resolve in freshly retrieved JWKS');
  verifyProof(origin, jwk, envelope);

  const alteredRecord = structuredClone(envelope);
  alteredRecord.record.title = 'Altered after signing';
  assert.throws(() => verifyProof(origin, jwk, alteredRecord), /record_digest|AssertionError/);
  const alteredSignature = structuredClone(envelope);
  const tokenParts = alteredSignature.proof.jws.split('.');
  tokenParts[2] = (tokenParts[2][0] === 'A' ? 'B' : 'A') + tokenParts[2].slice(1);
  alteredSignature.proof.jws = tokenParts.join('.');
  assert.throws(() => verifyProof(origin, jwk, alteredSignature));
  assert.throws(() => verifyProof('https://wrong-issuer.example', jwk, envelope), /iss/);
  assert.throws(() => verifyProof(origin, { ...jwk, kid: 'unknown-http-kid' }, envelope), /kid/);
  assert.throws(() => verifyProof(origin, { ...jwk, fep_status: 'revoked', fep_revoked_at: '2026-12-24T00:00:00Z' }, envelope), /revoked/);
  assert.throws(() => verifyProof(origin, { ...jwk, fep_status: 'retired', fep_not_after: '2026-12-01T00:00:00Z' }, envelope), /expired/);
  console.log('PASS: altered record, tampered signature, wrong issuer, unknown kid, revoked and expired keys rejected');

  const python = spawnSync('python', ['tools/fep-v0.2-python-vector/cross_verify.py'], {
    input: JSON.stringify({ origin, jwk, record: envelope.record, token: envelope.proof.jws }),
    cwd: repoRoot, encoding: 'utf8'
  });
  assert.equal(python.status, 0, python.stderr || 'independent Python verifier rejected HTTP-fetched proof');
  console.log('PASS: ' + label + ' discovery, same-origin JWKS, public list and signed record retrieved over HTTP');
  console.log('PASS: Node and independent Python verifiers accepted ' + label + ' record proof');
}


function createJwksCache() {
  let entry = null;
  const observedRevocations = new Map();
  const applyRevocationTombstones = (keys) => keys.map((key) => {
    const revokedAt = observedRevocations.get(key.kid);
    return revokedAt
      ? { ...key, fep_status: 'revoked', fep_revoked_at: revokedAt }
      : key;
  });
  return {
    async get(fetchJwks, now) {
      if (entry && now < entry.expiresAt) {
        return { outcome: 'fresh', keys: applyRevocationTombstones(entry.keys) };
      }
      try {
        const response = await fetchJwks();
        if (!response.ok) throw new Error('JWKS revalidation failed');
        const cacheControl = response.headers.get('cache-control') || '';
        const match = cacheControl.match(/(?:^|,)\s*max-age=(\d+)(?:\s*,|$)/i);
        if (!match) throw new Error('missing max-age');
        const maxAge = Number(match[1]);
        if (maxAge > 300) throw new Error('max-age exceeds 300 seconds');
        const body = await response.json();
        if (!Array.isArray(body.keys)) throw new Error('invalid JWKS body');
        for (const key of body.keys) {
          if (key.fep_status === 'revoked' && typeof key.kid === 'string') {
            observedRevocations.set(key.kid, key.fep_revoked_at);
          }
        }
        const keys = applyRevocationTombstones(body.keys);
        entry = { keys, expiresAt: now + maxAge * 1000 };
        return { outcome: 'revalidated', keys };
      } catch {
        entry = null;
        return { outcome: 'unavailable', keys: [] };
      }
    }
  };
}

async function verifyHttpFailureModes() {
  const remote = createServer((req, res) => {
    if (req.url === '/unavailable') {
      return sendJson(res, 503, { error: { code: 'temporarily_unavailable', message: 'Try again later', request_id: 'fault-503' } }, { 'retry-after': '30' });
    }
    if (req.url === '/malformed') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end('{"keys":[');
    }
    if (req.url === '/slow') {
      return setTimeout(() => sendJson(res, 200, { keys: [] }), 150);
    }
    if (req.url === '/redirect') {
      res.writeHead(302, { location: 'http://example.invalid/.well-known/aster-fep-jwks.json' });
      return res.end();
    }
    return sendJson(res, 404, { error: { code: 'record_not_found', message: 'Not found', request_id: 'fault-404' } });
  });
  await new Promise((resolve) => remote.listen(0, '127.0.0.1', resolve));
  const base = 'http://127.0.0.1:' + remote.address().port;
  try {
    const unavailable = await fetch(base + '/unavailable');
    assert.equal(unavailable.status, 503);
    assert.equal(unavailable.headers.get('retry-after'), '30');
    const error = await unavailable.json();
    assert.equal(error.error.code, 'temporarily_unavailable');

    const malformed = await fetch(base + '/malformed');
    await assert.rejects(() => malformed.json(), SyntaxError);

    await assert.rejects(
      () => fetch(base + '/slow', { signal: AbortSignal.timeout(30) }),
      (error) => error.name === 'TimeoutError' || error.name === 'AbortError'
    );

    const redirect = await fetch(base + '/redirect', { redirect: 'manual' });
    assert.equal(redirect.status, 302);
    assert.equal(new URL(redirect.headers.get('location')).origin, 'http://example.invalid');

    const missing = await fetch(base + '/missing');
    assert.equal(missing.status, 404);
    assert.equal((await missing.json()).error.code, 'record_not_found');

    console.log('PASS: HTTP 503 preserves temporarily_unavailable and Retry-After');
    console.log('PASS: malformed JSON is rejected');
    console.log('PASS: delayed HTTP response is stopped by client timeout');
    console.log('PASS: cross-origin redirect is observable and can be refused');
    console.log('PASS: HTTP 404 returns the documented record_not_found envelope');
  } finally {
    await new Promise((resolve) => remote.close(resolve));
  }
}

async function verifyJwksCachePolicy() {
  const cache = createJwksCache();
  const active = { kid: 'cache-key-1', fep_status: 'active' };
  const revoked = { kid: 'cache-key-1', fep_status: 'revoked', fep_revoked_at: '2026-12-24T00:00:00Z' };
  let fetchCount = 0;
  const response = (keys, maxAge = 60) => ({
    ok: true,
    headers: new Headers({ 'cache-control': 'public, max-age=' + maxAge }),
    json: async () => ({ keys })
  });
  const first = await cache.get(async () => { fetchCount++; return response([active]); }, 1000);
  assert.equal(first.outcome, 'revalidated');
  assert.equal(first.keys[0].fep_status, 'active');
  const hit = await cache.get(async () => { fetchCount++; return response([revoked]); }, 2000);
  assert.equal(hit.outcome, 'fresh', 'fresh cache must be used without unnecessary revalidation');
  assert.equal(hit.keys[0].fep_status, 'active');
  assert.equal(fetchCount, 1);
  const failed = await cache.get(async () => { fetchCount++; throw new Error('network down'); }, 62000);
  assert.equal(failed.outcome, 'unavailable', 'expired JWKS must not be used when revalidation fails');
  assert.equal(failed.keys.length, 0);
  const recovered = await cache.get(async () => { fetchCount++; return response([revoked]); }, 63000);
  assert.equal(recovered.outcome, 'revalidated');
  assert.equal(recovered.keys[0].fep_status, 'revoked', 'revalidated revocation must replace cached eligibility');
  assert.equal(fetchCount, 3);
  const rolledBack = await cache.get(async () => { fetchCount++; return response([active]); }, 123000);
  assert.equal(rolledBack.outcome, 'revalidated');
  assert.equal(rolledBack.keys[0].fep_status, 'revoked', 'a previously observed revocation must survive an older active JWKS snapshot');
  assert.equal(rolledBack.keys[0].fep_revoked_at, revoked.fep_revoked_at);
  const rolledBackHit = await cache.get(async () => { fetchCount++; return response([active]); }, 124000);
  assert.equal(rolledBackHit.outcome, 'fresh');
  assert.equal(rolledBackHit.keys[0].fep_status, 'revoked', 'fresh cache reads must preserve the revocation tombstone');
  assert.equal(fetchCount, 4);
  const badTtl = await cache.get(async () => { fetchCount++; return response([active], 301); }, 183000);
  assert.equal(badTtl.outcome, 'unavailable', 'JWKS max-age greater than 300 must fail closed');

  const lifecycleCache = createJwksCache();
  const lifecycleActive = { kid: 'lifecycle-key-1', fep_status: 'active' };
  const lifecycleRetired = { kid: 'lifecycle-key-1', fep_status: 'retired' };
  const lifecycleRevoked = { kid: 'lifecycle-key-1', fep_status: 'revoked', fep_revoked_at: '2026-12-25T00:00:00Z' };
  const activeState = await lifecycleCache.get(async () => response([lifecycleActive]), 200000);
  assert.equal(activeState.keys[0].fep_status, 'active');
  const retiredState = await lifecycleCache.get(async () => response([lifecycleRetired]), 261000);
  assert.equal(retiredState.keys[0].fep_status, 'retired', 'retired keys remain eligible for verification');
  const revokedState = await lifecycleCache.get(async () => response([lifecycleRevoked]), 322000);
  assert.equal(revokedState.keys[0].fep_status, 'revoked', 'revocation overrides retired state');
  const retiredRollback = await lifecycleCache.get(async () => response([lifecycleRetired]), 383000);
  assert.equal(retiredRollback.keys[0].fep_status, 'revoked', 'retired snapshot cannot undo revocation');
  const removedKey = await lifecycleCache.get(async () => response([]), 444000);
  assert.equal(removedKey.keys.length, 0, 'key removal alone is represented as absence, not revocation');
  const activeRollback = await lifecycleCache.get(async () => response([lifecycleActive]), 505000);
  assert.equal(activeRollback.keys[0].fep_status, 'revoked', 'reintroduced active snapshot cannot undo a previously observed revocation');
  assert.equal(activeRollback.keys[0].fep_revoked_at, lifecycleRevoked.fep_revoked_at);
  console.log('PASS: active to retired to revoked transition is monotonic and terminal');
  console.log('PASS: removal does not erase a revocation tombstone; reintroduced key remains revoked');
  console.log('PASS: fresh JWKS cache is reused only within max-age');
  console.log('PASS: expired JWKS plus failed revalidation returns unavailable without stale keys');
  console.log('PASS: successful revalidation immediately replaces cached active key with revoked key');
  console.log('PASS: an observed revocation cannot be undone by a later active JWKS snapshot');
  console.log('PASS: JWKS max-age greater than 300 seconds is rejected');
}

const a = await startParticipant('participant-a', 'publisher-a', 'a-http-ephemeral-1');
const b = await startParticipant('participant-b', 'publisher-b', 'b-http-ephemeral-1');
try {
  await retrieveAndVerify(a, 'Participant A');
  await retrieveAndVerify(b, 'Participant B');
  await verifyJwksCachePolicy();
  await verifyHttpFailureModes();
  console.log('PASS: two distinct localhost HTTP origins completed bidirectional FEP 0.2 proof verification');
  console.log('NOTE: localhost integration only; not a production HTTPS, DNS, SSRF or independent-operator test');
} finally {
  await Promise.all([new Promise((resolve) => a.server.close(resolve)), new Promise((resolve) => b.server.close(resolve))]);
}
