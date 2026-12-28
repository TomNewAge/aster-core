import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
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
