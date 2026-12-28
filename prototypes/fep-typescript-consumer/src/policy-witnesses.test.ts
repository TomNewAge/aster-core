import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { digestRecoveryPolicy } from "./policy-governance.js";
import { signRecoveryPolicyBootstrap } from "./policy-bootstrap.js";
import { applyWitnessedRecoveryPolicyBootstrap } from "./witnessed-policy-activation.js";
import { serializeRecoveryPolicyBootstrap } from "./policy-bootstrap.js";
import { policySubjectDigest, signPolicyWitnessAttestation as signCheckpointWitness, type PolicyWitnessStatement as CheckpointWitnessStatement } from "./policy-witness.js";
import { digestPolicyOperation, signPolicyWitnessAttestation, verifyPolicyWitnessAttestation,
  type PolicyWitnessStatement } from "./policy-witnesses.js";

const pem=(key:ReturnType<typeof generateKeyPairSync>["publicKey"])=>key.export({type:"spki",format:"pem"}).toString();

test("verifies independent witness quorum against an immutable witness-set snapshot",()=>{
  const store=new SqliteSyncStore(),a=generateKeyPairSync("ed25519"),b=generateKeyPairSync("ed25519"),c=generateKeyPairSync("ed25519");
  const participant="participant:witnesses";
  store.registerPolicyWitness(participant,"w-a",pem(a.publicKey));
  store.registerPolicyWitness(participant,"w-b",pem(b.publicKey));
  store.registerPolicyWitness(participant,"w-c",pem(c.publicKey));
  store.createPolicyWitnessSet(participant,"wset-1",2,["w-a","w-b"]);
  const payload='{"genesis":"policy-v1","participant":"participant:witnesses"}';
  const statement:PolicyWitnessStatement={schema:"aster-fep-policy-witness-attestation",version:"0.1-alpha",
    participant_id:participant,operation:"bootstrap",operation_sha256:digestPolicyOperation(payload),
    witness_set_version:"wset-1",issued_at:"2026-12-29T00:00:00.000Z",expires_at:"2026-12-30T00:00:00.000Z"};
  const attestation=signPolicyWitnessAttestation(statement,[
    {witness_id:"w-a",private_key:a.privateKey},{witness_id:"w-b",private_key:b.privateKey}
  ]);
  assert.deepEqual(verifyPolicyWitnessAttestation(store,attestation,"bootstrap",digestPolicyOperation(payload),
    new Date("2026-12-29T01:00:00.000Z")),{valid:true,witnessCount:2,threshold:2});
  assert.deepEqual(verifyPolicyWitnessAttestation(store,attestation,"transition",digestPolicyOperation(payload),
    new Date("2026-12-29T01:00:00.000Z")),{valid:false,reason:"operation_mismatch"});
  assert.deepEqual(verifyPolicyWitnessAttestation(store,attestation,"bootstrap","0".repeat(64),
    new Date("2026-12-29T01:00:00.000Z")),{valid:false,reason:"operation_digest_mismatch"});
  store.close();
});

test("rejects insufficient witnesses and preserves old witness-set snapshots after revocation",()=>{
  const store=new SqliteSyncStore(),a=generateKeyPairSync("ed25519"),b=generateKeyPairSync("ed25519");
  const participant="participant:witness-revocation";
  store.registerPolicyWitness(participant,"w-a",pem(a.publicKey));
  store.registerPolicyWitness(participant,"w-b",pem(b.publicKey));
  store.createPolicyWitnessSet(participant,"wset-1",2,["w-a","w-b"]);
  assert.equal(store.revokePolicyWitness(participant,"w-a","2026-12-29T02:00:00.000Z"),true);
  assert.equal(store.getPolicyWitnessSet(participant,"wset-1")?.witnesses.length,2);
  assert.throws(()=>store.createPolicyWitnessSet(participant,"wset-2",1,["w-a"]));
  const payload="policy transition";
  const statement:PolicyWitnessStatement={schema:"aster-fep-policy-witness-attestation",version:"0.1-alpha",
    participant_id:participant,operation:"transition",operation_sha256:digestPolicyOperation(payload),
    witness_set_version:"wset-1",issued_at:"2026-12-29T00:00:00.000Z",expires_at:"2026-12-30T00:00:00.000Z"};
  const one=signPolicyWitnessAttestation(statement,[{witness_id:"w-b",private_key:b.privateKey}]);
  assert.deepEqual(verifyPolicyWitnessAttestation(store,one,"transition",digestPolicyOperation(payload),
    new Date("2026-12-29T01:00:00.000Z")),{valid:false,reason:"insufficient_witnesses"});
  store.close();
});

test("witnessed bootstrap requires both authority approval and independent witness quorum",()=>{
  const store=new SqliteSyncStore(),authority=generateKeyPairSync("ed25519"),w1=generateKeyPairSync("ed25519"),w2=generateKeyPairSync("ed25519");
  const participant="participant:witnessed-bootstrap";
  store.registerRecoveryAuthority(participant,"authority",pem(authority.publicKey));
  store.createRecoveryPolicy(participant,"genesis",1,["authority"]);
  store.registerPolicyWitness(participant,"w1",pem(w1.publicKey));
  store.registerPolicyWitness(participant,"w2",pem(w2.publicKey));
  store.createPolicyWitnessSet(participant,"witness-v1",2,["w1","w2"]);
  const statement={schema:"aster-fep-recovery-policy-bootstrap" as const,version:"0.1-alpha" as const,
    participant_id:participant,policy_version:"genesis",policy_sha256:digestRecoveryPolicy(store.getRecoveryPolicy(participant,"genesis")!),
    issued_at:"2026-12-29T00:00:00.000Z",expires_at:"2026-12-30T00:00:00.000Z"};
  const bootstrap=signRecoveryPolicyBootstrap(statement,[{authority_id:"authority",private_key:authority.privateKey}]);
  const payload=JSON.stringify({schema:statement.schema,version:statement.version,participant_id:statement.participant_id,
    policy_version:statement.policy_version,policy_sha256:statement.policy_sha256,issued_at:statement.issued_at,expires_at:statement.expires_at});
  const witnessStatement:CheckpointWitnessStatement={schema:"aster-fep-policy-witness-attestation",version:"0.1-alpha",
    participant_id:participant,witness_set_version:"witness-v1",subject_type:"policy_bootstrap",
    subject_sha256:policySubjectDigest(serializeRecoveryPolicyBootstrap(statement)),
    issued_at:"2026-12-29T00:00:00.000Z",expires_at:"2026-12-30T00:00:00.000Z"};
  const attestation=signCheckpointWitness(witnessStatement,[
    {witness_id:"w1",private_key:w1.privateKey},{witness_id:"w2",private_key:w2.privateKey}]);
  applyWitnessedRecoveryPolicyBootstrap(store,bootstrap,attestation,new Date("2026-12-29T01:00:00.000Z"));
  assert.equal(store.getActiveRecoveryPolicyVersion(participant),"genesis");
  store.close();
});
