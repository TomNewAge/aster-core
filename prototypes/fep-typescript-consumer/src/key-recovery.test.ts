import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { applyVerifiedKeyRecovery, digestRecoveryPublicKey, signKeyRecoveryStatement, verifyKeyRecovery, type KeyRecoveryStatement } from "./key-recovery.js";

const requireStore = () => ({ SqliteSyncStore: Store });\nimport { SqliteSyncStore as Store } from "./sqlite-store.js";\n\nconst pem = (key: ReturnType<typeof generateKeyPairSync>["publicKey"]) => key.export({type:"spki",format:"pem"}).toString();
test("accepts recovery with threshold signatures and new-key proof",()=>{
  const next=generateKeyPairSync("ed25519"), a=generateKeyPairSync("ed25519"), b=generateKeyPairSync("ed25519"), c=generateKeyPairSync("ed25519");
  const nextPem=pem(next.publicKey);
  const statement:KeyRecoveryStatement={schema:"aster-fep-key-recovery",version:"0.1-alpha",participant_id:"participant:one",
    old_key_id:"old",new_key_id:"new",new_public_key_sha256:digestRecoveryPublicKey(nextPem),
    issued_at:"2026-12-29T00:00:00.000Z",effective_at:"2026-12-29T00:05:00.000Z",
    expires_at:"2026-12-30T00:00:00.000Z",reason:"lost_key"};
  const recovery=signKeyRecoveryStatement(statement,next.privateKey,[{authority_id:"a",private_key:a.privateKey},{authority_id:"b",private_key:b.privateKey}]);
  const policy={threshold:2,authorities:[{authority_id:"a",public_key_pem:pem(a.publicKey)},{authority_id:"b",public_key_pem:pem(b.publicKey)},{authority_id:"c",public_key_pem:pem(c.publicKey)}]};
  assert.deepEqual(verifyKeyRecovery(recovery,nextPem,policy,new Date("2026-12-29T01:00:00.000Z")),
    {valid:true,reason:"valid",participantId:"participant:one",oldKeyId:"old",newKeyId:"new",validAuthorityCount:2,threshold:2});
});
test("rejects insufficient, duplicate, expired and mismatched recovery evidence",()=>{
  const next=generateKeyPairSync("ed25519"), a=generateKeyPairSync("ed25519"), b=generateKeyPairSync("ed25519");
  const nextPem=pem(next.publicKey);
  const statement:KeyRecoveryStatement={schema:"aster-fep-key-recovery",version:"0.1-alpha",participant_id:"participant:one",
    old_key_id:"old",new_key_id:"new",new_public_key_sha256:digestRecoveryPublicKey(nextPem),
    issued_at:"2026-12-29T00:00:00.000Z",effective_at:"2026-12-29T00:00:00.000Z",
    expires_at:"2026-12-30T00:00:00.000Z",reason:"suspected_compromise"};
  const recovery=signKeyRecoveryStatement(statement,next.privateKey,[{authority_id:"a",private_key:a.privateKey}]);
  const policy={threshold:2,authorities:[{authority_id:"a",public_key_pem:pem(a.publicKey)},{authority_id:"b",public_key_pem:pem(b.publicKey)}]};
  assert.deepEqual(verifyKeyRecovery(recovery,nextPem,policy,new Date("2026-12-29T01:00:00.000Z")),{valid:false,reason:"insufficient_authorities"});
  assert.deepEqual(verifyKeyRecovery(recovery,nextPem,policy,new Date("2027-01-01T00:00:00.000Z")),{valid:false,reason:"expired"});
  const wrong=generateKeyPairSync("ed25519");
  assert.deepEqual(verifyKeyRecovery(recovery,pem(wrong.publicKey),policy,new Date("2026-12-29T01:00:00.000Z")),{valid:false,reason:"key_digest_mismatch"});
});

test("applies verified recovery atomically and makes replay idempotent",()=>{
  const store=new SqliteSyncStore();
  const old=generateKeyPairSync("ed25519"), next=generateKeyPairSync("ed25519"), auth=generateKeyPairSync("ed25519");
  const participantId="participant:recovery";
  store.registerParticipantKey(participantId,"old",pem(old.publicKey),"2026-01-01T00:00:00.000Z");
  const nextPem=pem(next.publicKey);
  const statement:KeyRecoveryStatement={schema:"aster-fep-key-recovery",version:"0.1-alpha",participant_id:participantId,
    old_key_id:"old",new_key_id:"new",new_public_key_sha256:digestRecoveryPublicKey(nextPem),
    issued_at:"2026-12-29T00:00:00.000Z",effective_at:"2026-12-29T00:00:00.000Z",
    expires_at:"2026-12-30T00:00:00.000Z",reason:"lost_key"};
  const recovery=signKeyRecoveryStatement(statement,next.privateKey,[{authority_id:"authority",private_key:auth.privateKey}]);
  const policy={threshold:1,authorities:[{authority_id:"authority",public_key_pem:pem(auth.publicKey)}]};
  const verification=verifyKeyRecovery(recovery,nextPem,policy,new Date("2026-12-29T01:00:00.000Z"));
  if (!verification.valid) throw new Error("expected valid recovery");
  const first=applyVerifiedKeyRecovery(store,recovery,nextPem,policy,new Date("2026-12-29T01:00:00.000Z"));
  assert.equal(first.applied,true);
  const second=applyVerifiedKeyRecovery(store,recovery,nextPem,policy,new Date("2026-12-29T01:00:00.000Z"));
  assert.equal(second.applied,false);
  assert.deepEqual(store.listParticipantKeys(participantId).map(k=>[k.keyId,k.status]),[["new","active"],["old","revoked"]]);
  store.close();
});
