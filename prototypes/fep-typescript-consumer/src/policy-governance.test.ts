import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { applyRecoveryPolicyBootstrap, signRecoveryPolicyBootstrap, verifyRecoveryPolicyBootstrap, serializeRecoveryPolicyBootstrap } from "./policy-bootstrap.js";
import { signPolicyWitnessAttestation, policySubjectDigest } from "./policy-witness.js";
import { applyRecoveryPolicyTransition, digestRecoveryPolicy, signRecoveryPolicyTransition,
  verifyRecoveryPolicyTransition, serializeRecoveryPolicyTransition, type RecoveryPolicyTransitionStatement } from "./policy-governance.js";

const pem=(key:ReturnType<typeof generateKeyPairSync>["publicKey"])=>key.export({type:"spki",format:"pem"}).toString();

function witnessSet(store:SqliteSyncStore,participant:string,version:string,threshold:number) {
  const keys=Array.from({length:threshold},()=>generateKeyPairSync("ed25519"));
  const ids=keys.map((_,i)=>version+"-w"+i);
  keys.forEach((key,i)=>store.registerPolicyWitness(participant,ids[i],pem(key.publicKey)));
  store.createPolicyWitnessSet(participant,version,threshold,ids);
  return {keys,ids};
}
function witnessProof(participant:string,setVersion:string,subjectType:"policy_bootstrap"|"policy_transition",digest:string,
  keys:ReturnType<typeof generateKeyPairSync>[],ids:string[],at:string) {
  return signPolicyWitnessAttestation({schema:"aster-fep-policy-witness-attestation",version:"0.1-alpha",
    participant_id:participant,witness_set_version:setVersion,subject_type:subjectType,subject_sha256:digest,
    issued_at:at,expires_at:"2027-01-02T00:00:00.000Z"},
    keys.map((key,i)=>({witness_id:ids[i],private_key:key.privateKey})));
}

test("bootstrap and transition require both authority and independent witness quorums",()=>{
  const store=new SqliteSyncStore(),a=generateKeyPairSync("ed25519"),b=generateKeyPairSync("ed25519"),c=generateKeyPairSync("ed25519");
  const participant="participant:governance";
  store.registerRecoveryAuthority(participant,"a",pem(a.publicKey));store.registerRecoveryAuthority(participant,"b",pem(b.publicKey));
  store.registerRecoveryAuthority(participant,"c",pem(c.publicKey));
  store.createRecoveryPolicy(participant,"v1",2,["a","b"]);
  assert.equal(store.getActiveRecoveryPolicyVersion(participant),null);
  const bootstrapStatement={schema:"aster-fep-recovery-policy-bootstrap" as const,version:"0.1-alpha" as const,
    participant_id:participant,policy_version:"v1",policy_sha256:digestRecoveryPolicy(store.getRecoveryPolicy(participant,"v1")!),
    issued_at:"2026-12-28T00:00:00.000Z",expires_at:"2027-01-01T00:00:00.000Z"};
  const bootstrap=signRecoveryPolicyBootstrap(bootstrapStatement,[{authority_id:"a",private_key:a.privateKey},{authority_id:"b",private_key:b.privateKey}]);
  const bs=witnessSet(store,participant,"wset1",2);
  const bootstrapDigest=policySubjectDigest(serializeRecoveryPolicyBootstrap(bootstrap.statement));
  const bootstrapWitnesses=witnessProof(participant,"wset1","policy_bootstrap",bootstrapDigest,bs.keys,bs.ids,"2026-12-28T00:00:00.000Z");
  applyRecoveryPolicyBootstrap(store,bootstrap,bootstrapWitnesses,new Date("2026-12-28T01:00:00.000Z"));
  assert.equal(store.getActiveRecoveryPolicyVersion(participant),"v1");

  store.createRecoveryPolicy(participant,"v2",2,["b","c"]);
  const statement:RecoveryPolicyTransitionStatement={schema:"aster-fep-recovery-policy-transition",version:"0.1-alpha",
    participant_id:participant,from_policy_version:"v1",to_policy_version:"v2",
    target_policy_sha256:digestRecoveryPolicy(store.getRecoveryPolicy(participant,"v2")!),
    issued_at:"2026-12-29T00:00:00.000Z",effective_at:"2026-12-29T00:05:00.000Z",expires_at:"2026-12-31T00:00:00.000Z"};
  const transition=signRecoveryPolicyTransition(statement,[{authority_id:"a",private_key:a.privateKey},{authority_id:"b",private_key:b.privateKey}]);
  assert.equal(verifyRecoveryPolicyTransition(store,transition,new Date("2026-12-29T01:00:00.000Z")).valid,true);
  const ts=witnessSet(store,participant,"wset2",2);
  const transitionDigest=policySubjectDigest(serializeRecoveryPolicyTransition(transition.statement));
  const transitionWitnesses=witnessProof(participant,"wset2","policy_transition",transitionDigest,ts.keys,ts.ids,"2026-12-29T00:00:00.000Z");
  assert.equal(applyRecoveryPolicyTransition(store,transition,transitionWitnesses,new Date("2026-12-29T01:00:00.000Z")).applied,true);
  assert.equal(store.getActiveRecoveryPolicyVersion(participant),"v2");
  const transparency=store.listPolicyTransparencyLog(participant);
  assert.equal(transparency.length,2);
  assert.deepEqual(store.verifyPolicyTransparencyLog(participant),{valid:true,entries:2,reason:"valid"});
  assert.equal(transparency[1].previousHash,transparency[0].entryHash);
  store.database.prepare("UPDATE fep_policy_transparency_log SET occurred_at=? WHERE participant_id=? AND sequence=1")
    .run("2026-12-29T02:00:00.000Z",participant);
  assert.deepEqual(store.verifyPolicyTransparencyLog(participant),{valid:false,entries:2,reason:"entry_hash_mismatch"});
  assert.throws(()=>applyRecoveryPolicyTransition(store,transition,transitionWitnesses,new Date("2026-12-29T01:00:00.000Z")),/stale_policy_head/);
  store.close();
});

test("rejects bootstrap without witness quorum and rejects insufficient policy approvals",()=>{
  const store=new SqliteSyncStore(),a=generateKeyPairSync("ed25519"),b=generateKeyPairSync("ed25519");
  const participant="participant:negative";
  store.registerRecoveryAuthority(participant,"a",pem(a.publicKey));store.registerRecoveryAuthority(participant,"b",pem(b.publicKey));
  store.createRecoveryPolicy(participant,"v1",2,["a","b"]);
  const statement={schema:"aster-fep-recovery-policy-bootstrap" as const,version:"0.1-alpha" as const,
    participant_id:participant,policy_version:"v1",policy_sha256:digestRecoveryPolicy(store.getRecoveryPolicy(participant,"v1")!),
    issued_at:"2026-12-29T00:00:00.000Z",expires_at:"2027-01-01T00:00:00.000Z"};
  const bootstrap=signRecoveryPolicyBootstrap(statement,[{authority_id:"a",private_key:a.privateKey},{authority_id:"b",private_key:b.privateKey}]);
  const unsigned=signPolicyWitnessAttestation({schema:"aster-fep-policy-witness-attestation",version:"0.1-alpha",
    participant_id:participant,witness_set_version:"missing",subject_type:"policy_bootstrap",
    subject_sha256:policySubjectDigest(serializeRecoveryPolicyBootstrap(bootstrap.statement)),
    issued_at:"2026-12-29T00:00:00.000Z",expires_at:"2027-01-01T00:00:00.000Z"},[]);
  assert.throws(()=>applyRecoveryPolicyBootstrap(store,bootstrap,unsigned,new Date("2026-12-29T01:00:00.000Z")),/witness verification failed/);
  assert.equal(store.getActiveRecoveryPolicyVersion(participant),null);
  const one=signRecoveryPolicyBootstrap(statement,[{authority_id:"a",private_key:a.privateKey}]);
  assert.deepEqual(verifyRecoveryPolicyBootstrap(store,one,new Date("2026-12-29T01:00:00.000Z")),
    {valid:false,reason:"insufficient_approvals"});
  store.close();
});
