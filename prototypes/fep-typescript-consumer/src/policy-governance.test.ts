import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { applyRecoveryPolicyBootstrap, signRecoveryPolicyBootstrap, verifyRecoveryPolicyBootstrap, serializeRecoveryPolicyBootstrap } from "./policy-bootstrap.js";
import { signPolicyWitnessAttestation, policySubjectDigest } from "./policy-witness.js";
import { applyRecoveryPolicyTransition, digestRecoveryPolicy, signRecoveryPolicyTransition,
  verifyRecoveryPolicyTransition, serializeRecoveryPolicyTransition, type RecoveryPolicyTransitionStatement } from "./policy-governance.js";

const pem=(key:ReturnType<typeof generateKeyPairSync>["publicKey"])=>key.export({type:"spki",format:"pem"}).toString();

test("activates a new recovery policy with threshold approval from the current policy",()=>{
  const store=new SqliteSyncStore(),a=generateKeyPairSync("ed25519"),b=generateKeyPairSync("ed25519"),c=generateKeyPairSync("ed25519");
  const participant="participant:governance";
  store.registerRecoveryAuthority(participant,"a",pem(a.publicKey));
  store.registerRecoveryAuthority(participant,"b",pem(b.publicKey));
  store.registerRecoveryAuthority(participant,"c",pem(c.publicKey));
  store.createRecoveryPolicy(participant,"v1",2,["a","b"],"2026-12-28T00:00:00.000Z");
  const bootstrapStatement={schema:"aster-fep-recovery-policy-bootstrap" as const,version:"0.1-alpha" as const,
    participant_id:participant,policy_version:"v1",policy_sha256:digestRecoveryPolicy(store.getRecoveryPolicy(participant,"v1")!),
    issued_at:"2026-12-28T00:00:00.000Z",expires_at:"2026-12-31T00:00:00.000Z"};
  const bootstrap=signRecoveryPolicyBootstrap(bootstrapStatement,[{authority_id:"a",private_key:a.privateKey},{authority_id:"b",private_key:b.privateKey}]);
  const w1=generateKeyPairSync("ed25519"),w2=generateKeyPairSync("ed25519");
  store.registerPolicyWitness(participant,"w1",pem(w1.publicKey));store.registerPolicyWitness(participant,"w2",pem(w2.publicKey));
  store.createPolicyWitnessSet(participant,"wset1",2,["w1","w2"]);
  const witnesses=signPolicyWitnessAttestation({schema:"aster-fep-policy-witness-attestation",version:"0.1-alpha",participant_id:participant,
    witness_set_version:"wset1",subject_type:"policy_bootstrap",subject_sha256:policySubjectDigest(serializeRecoveryPolicyBootstrap(bootstrap.statement)),
    issued_at:"2026-12-28T00:00:00.000Z",expires_at:"2026-12-31T00:00:00.000Z"},[{witness_id:"w1",private_key:w1.privateKey},{witness_id:"w2",private_key:w2.privateKey}]);
  applyRecoveryPolicyBootstrap(store,bootstrap,witnesses,new Date("2026-12-28T01:00:00.000Z"));
  store.createRecoveryPolicy(participant,"v2",2,["b","c"],"2026-12-29T00:00:00.000Z");
  const target=store.getRecoveryPolicy(participant,"v2")!;
  const statement:RecoveryPolicyTransitionStatement={schema:"aster-fep-recovery-policy-transition",version:"0.1-alpha",
    participant_id:participant,from_policy_version:"v1",to_policy_version:"v2",target_policy_sha256:digestRecoveryPolicy(target),
    issued_at:"2026-12-29T00:00:00.000Z",effective_at:"2026-12-29T00:05:00.000Z",expires_at:"2026-12-30T00:00:00.000Z"};
  const transition=signRecoveryPolicyTransition(statement,[{authority_id:"a",private_key:a.privateKey},{authority_id:"b",private_key:b.privateKey}]);
  assert.equal(verifyRecoveryPolicyTransition(store,transition,new Date("2026-12-29T01:00:00.000Z")).valid,true);
  const w1=generateKeyPairSync("ed25519"),w2=generateKeyPairSync("ed25519");
  store.registerPolicyWitness(participant,"w1",pem(w1.publicKey));store.registerPolicyWitness(participant,"w2",pem(w2.publicKey));
  store.createPolicyWitnessSet(participant,"wset1",2,["w1","w2"]);
  const witnessStatement={schema:"aster-fep-policy-witness-attestation" as const,version:"0.1-alpha" as const,
    participant_id:participant,witness_set_version:"wset1",subject_type:"policy_transition" as const,
    subject_sha256:policySubjectDigest(serializeRecoveryPolicyTransition(transition.statement)),
    issued_at:"2026-12-29T00:00:00.000Z",expires_at:"2026-12-30T00:00:00.000Z"};
  const witnesses=signPolicyWitnessAttestation(witnessStatement,[{witness_id:"w1",private_key:w1.privateKey},{witness_id:"w2",private_key:w2.privateKey}]);
  const applied=applyRecoveryPolicyTransition(store,transition,witnesses,new Date("2026-12-29T01:00:00.000Z"));
  assert.equal(applied.applied,true);
  assert.equal(store.getActiveRecoveryPolicyVersion(participant),"v2");
  assert.throws(()=>applyRecoveryPolicyTransition(store,transition,witnesses,new Date("2026-12-29T01:00:00.000Z")),/stale_policy_head/);
  store.close();
});

test("rejects policy transition with insufficient old-policy approvals or altered target",()=>{
  const store=new SqliteSyncStore(),a=generateKeyPairSync("ed25519"),b=generateKeyPairSync("ed25519"),c=generateKeyPairSync("ed25519");
  const participant="participant:governance-negative";
  store.registerRecoveryAuthority(participant,"a",pem(a.publicKey));
  store.registerRecoveryAuthority(participant,"b",pem(b.publicKey));
  store.registerRecoveryAuthority(participant,"c",pem(c.publicKey));
  store.createRecoveryPolicy(participant,"v1",2,["a","b"]);
  const bootstrapStatement={schema:"aster-fep-recovery-policy-bootstrap" as const,version:"0.1-alpha" as const,
    participant_id:participant,policy_version:"v1",policy_sha256:digestRecoveryPolicy(store.getRecoveryPolicy(participant,"v1")!),
    issued_at:"2026-12-28T00:00:00.000Z",expires_at:"2026-12-31T00:00:00.000Z"};
  const bootstrap=signRecoveryPolicyBootstrap(bootstrapStatement,[{authority_id:"a",private_key:a.privateKey},{authority_id:"b",private_key:b.privateKey}]);
  applyRecoveryPolicyBootstrap(store,bootstrap,new Date("2026-12-28T01:00:00.000Z"));
  store.createRecoveryPolicy(participant,"v2",1,["c"]);
  const target=store.getRecoveryPolicy(participant,"v2")!;
  const statement:RecoveryPolicyTransitionStatement={schema:"aster-fep-recovery-policy-transition",version:"0.1-alpha",
    participant_id:participant,from_policy_version:"v1",to_policy_version:"v2",target_policy_sha256:digestRecoveryPolicy(target),
    issued_at:"2026-12-29T00:00:00.000Z",effective_at:"2026-12-29T00:00:00.000Z",expires_at:"2026-12-30T00:00:00.000Z"};
  const one=signRecoveryPolicyTransition(statement,[{authority_id:"a",private_key:a.privateKey}]);
  assert.deepEqual(verifyRecoveryPolicyTransition(store,one,new Date("2026-12-29T01:00:00.000Z")),
    {valid:false,reason:"insufficient_approvals"});
  const tampered={...statement,target_policy_sha256:"0".repeat(64)};
  const signed=signRecoveryPolicyTransition(tampered,[{authority_id:"a",private_key:a.privateKey},{authority_id:"b",private_key:b.privateKey}]);
  assert.deepEqual(verifyRecoveryPolicyTransition(store,signed,new Date("2026-12-29T01:00:00.000Z")),
    {valid:false,reason:"target_policy_digest_mismatch"});
  store.close();
});

test("rejects unsigned bootstrap and prevents implicit activation on policy creation",()=>{
  const store=new SqliteSyncStore(),a=generateKeyPairSync("ed25519");
  const participant="participant:bootstrap";
  store.registerRecoveryAuthority(participant,"a",pem(a.publicKey));
  store.createRecoveryPolicy(participant,"genesis",1,["a"]);
  assert.equal(store.getActiveRecoveryPolicyVersion(participant),null);
  const statement={schema:"aster-fep-recovery-policy-bootstrap" as const,version:"0.1-alpha" as const,
    participant_id:participant,policy_version:"genesis",
    policy_sha256:digestRecoveryPolicy(store.getRecoveryPolicy(participant,"genesis")!),
    issued_at:"2026-12-29T00:00:00.000Z",expires_at:"2026-12-30T00:00:00.000Z"};
  const unsigned=signRecoveryPolicyBootstrap(statement,[]);
  assert.deepEqual((awaitlessVerify(store,unsigned)).reason,"insufficient_approvals");
  const signed=signRecoveryPolicyBootstrap(statement,[{authority_id:"a",private_key:a.privateKey}]);
  applyRecoveryPolicyBootstrap(store,signed,new Date("2026-12-29T01:00:00.000Z"));
  assert.equal(store.getActiveRecoveryPolicyVersion(participant),"genesis");
  store.close();
});
function awaitlessVerify(store:SqliteSyncStore,bootstrap:Parameters<typeof signRecoveryPolicyBootstrap>[0] extends never ? never : ReturnType<typeof signRecoveryPolicyBootstrap>) {
  return verifyRecoveryPolicyBootstrap(store,bootstrap,new Date("2026-12-29T01:00:00.000Z"));
}
