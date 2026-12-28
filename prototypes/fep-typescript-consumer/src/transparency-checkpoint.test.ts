import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { exportTransparencyCheckpoint, importTransparencyCheckpoint, persistTransparencyCheckpoint,
  signTransparencyCheckpoint, verifyExportedTransparencyCheckpoint, verifyImportedTransparencyCheckpoint, verifyPersistedTransparencyCheckpoint,
  verifyTransparencyCheckpoint, type TransparencyCheckpointStatement } from "./transparency-checkpoint.js";

const pem=(key:ReturnType<typeof generateKeyPairSync>["publicKey"])=>key.export({type:"spki",format:"pem"}).toString();
function addLogEntry(store:SqliteSyncStore,participant:string) {
  const occurredAt="2026-12-29T00:00:00.000Z",subjectSha256="a".repeat(64),previousHash="0".repeat(64),sequence=1;
  const canonical=JSON.stringify({participant_id:participant,sequence,event_type:"policy_bootstrap",
    subject_sha256:subjectSha256,occurred_at:occurredAt,previous_hash:previousHash});
  const entryHash=createHash("sha256").update(canonical,"utf8").digest("hex");
  store.database.prepare("INSERT INTO fep_policy_transparency_log (participant_id,sequence,event_type,subject_sha256,occurred_at,previous_hash,entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .run(participant,sequence,"policy_bootstrap",subjectSha256,occurredAt,previousHash,entryHash);
  return entryHash;
}

test("signed checkpoint binds the exact transparency-log head and persists verifiably",()=>{
  const store=new SqliteSyncStore(),participant="participant:checkpoint",keys=[generateKeyPairSync("ed25519"),generateKeyPairSync("ed25519")];
  const ids=["w1","w2"];
  keys.forEach((key,i)=>store.registerPolicyWitness(participant,ids[i],pem(key.publicKey)));
  store.createPolicyWitnessSet(participant,"checkpoint-witnesses-v1",2,ids);
  const headHash=addLogEntry(store,participant);
  const statement:TransparencyCheckpointStatement={schema:"aster-fep-transparency-checkpoint",version:"0.1-alpha",
    participant_id:participant,log_sequence:1,log_head_hash:headHash,
    issued_at:"2026-12-29T00:01:00.000Z",expires_at:"2027-01-02T00:00:00.000Z"};
  const checkpoint=signTransparencyCheckpoint(statement,"checkpoint-witnesses-v1",
    keys.map((key,i)=>({witness_id:ids[i],private_key:key.privateKey})));
  const now=new Date("2026-12-29T01:00:00.000Z");
  assert.deepEqual(verifyTransparencyCheckpoint(store,checkpoint,now),
    {valid:true,sequence:1,headHash,witnessCount:2,threshold:2});
  assert.equal(persistTransparencyCheckpoint(store,checkpoint,now).saved,true);
  assert.equal(persistTransparencyCheckpoint(store,checkpoint,now).saved,false);
  assert.deepEqual(verifyPersistedTransparencyCheckpoint(store,participant,1,now),
    {valid:true,sequence:1,headHash,witnessCount:2,threshold:2});
  assert.equal(store.listTransparencyCheckpoints(participant).length,1);
  store.close();
});

test("rejects stale log heads, invalid witness quorum and altered persisted evidence",()=>{
  const store=new SqliteSyncStore(),participant="participant:checkpoint-negative",key=generateKeyPairSync("ed25519");
  store.registerPolicyWitness(participant,"w1",pem(key.publicKey));
  store.createPolicyWitnessSet(participant,"witnesses-v1",1,["w1"]);
  const headHash=addLogEntry(store,participant);
  const statement:TransparencyCheckpointStatement={schema:"aster-fep-transparency-checkpoint",version:"0.1-alpha",
    participant_id:participant,log_sequence:1,log_head_hash:headHash,
    issued_at:"2026-12-29T00:01:00.000Z",expires_at:"2027-01-02T00:00:00.000Z"};
  const checkpoint=signTransparencyCheckpoint(statement,"witnesses-v1",[{witness_id:"w1",private_key:key.privateKey}]);
  const now=new Date("2026-12-29T01:00:00.000Z");
  assert.equal(verifyTransparencyCheckpoint(store,{...checkpoint,statement:{...statement,log_head_hash:"b".repeat(64)}},now).valid,false);
  assert.equal(verifyTransparencyCheckpoint(store,{...checkpoint,witness_attestation:{...checkpoint.witness_attestation,signatures:[]}},now).valid,false);
  persistTransparencyCheckpoint(store,checkpoint,now);
  store.database.prepare("UPDATE fep_policy_transparency_log SET occurred_at=? WHERE participant_id=? AND sequence=1")
    .run("2026-12-29T03:00:00.000Z",participant);
  assert.equal(verifyPersistedTransparencyCheckpoint(store,participant,1,now).valid,false);
  store.close();
});

test("exports a portable checkpoint and verifies/imports it on an independent participant node",()=>{
  const source=new SqliteSyncStore(),receiver=new SqliteSyncStore(),participant="participant:cross-node";
  const witnessKeys=[generateKeyPairSync("ed25519"),generateKeyPairSync("ed25519")],ids=["w-a","w-b"];
  witnessKeys.forEach((key,i)=>{
    source.registerPolicyWitness(participant,ids[i],pem(key.publicKey));
    receiver.registerPolicyWitness(participant,ids[i],pem(key.publicKey));
  });
  source.createPolicyWitnessSet(participant,"cross-node-witnesses-v1",2,ids);
  receiver.createPolicyWitnessSet(participant,"cross-node-witnesses-v1",2,ids);
  const headHash=addLogEntry(source,participant);
  const statement:TransparencyCheckpointStatement={schema:"aster-fep-transparency-checkpoint",version:"0.1-alpha",
    participant_id:participant,log_sequence:1,log_head_hash:headHash,
    issued_at:"2026-12-29T00:01:00.000Z",expires_at:"2027-01-02T00:00:00.000Z"};
  const checkpoint=signTransparencyCheckpoint(statement,"cross-node-witnesses-v1",
    witnessKeys.map((key,i)=>({witness_id:ids[i],private_key:key.privateKey})));
  const now=new Date("2026-12-29T01:00:00.000Z");
  persistTransparencyCheckpoint(source,checkpoint,now);
  const envelope=exportTransparencyCheckpoint(source,participant,1);
  assert.deepEqual(verifyExportedTransparencyCheckpoint(receiver,envelope,now),
    {valid:true,participantId:participant,sequence:1,headHash,witnessCount:2,threshold:2});
  assert.deepEqual(importTransparencyCheckpoint(receiver,envelope,now),
    {valid:true,participantId:participant,sequence:1,headHash,witnessCount:2,threshold:2});
  assert.equal(receiver.getImportedTransparencyCheckpoint(participant,1)?.logHeadHash,headHash);
  assert.deepEqual(verifyImportedTransparencyCheckpoint(receiver,participant,1,now),
    {valid:true,participantId:participant,sequence:1,headHash,witnessCount:2,threshold:2});
  assert.deepEqual(importTransparencyCheckpoint(receiver,envelope,now),
    {valid:true,participantId:participant,sequence:1,headHash,witnessCount:2,threshold:2});
  source.close();receiver.close();
});

test("cross-node import rejects altered proofs, wrong witness keys and rollback against a trusted head",()=>{
  const source=new SqliteSyncStore(),receiver=new SqliteSyncStore(),participant="participant:cross-node-negative";
  const key=generateKeyPairSync("ed25519"),wrong=generateKeyPairSync("ed25519");
  source.registerPolicyWitness(participant,"w1",pem(key.publicKey));
  source.createPolicyWitnessSet(participant,"exchange-v1",1,["w1"]);
  const headHash=addLogEntry(source,participant);
  const statement:TransparencyCheckpointStatement={schema:"aster-fep-transparency-checkpoint",version:"0.1-alpha",
    participant_id:participant,log_sequence:1,log_head_hash:headHash,
    issued_at:"2026-12-29T00:01:00.000Z",expires_at:"2027-01-02T00:00:00.000Z"};
  const checkpoint=signTransparencyCheckpoint(statement,"exchange-v1",[{witness_id:"w1",private_key:key.privateKey}]);
  const now=new Date("2026-12-29T01:00:00.000Z");
  persistTransparencyCheckpoint(source,checkpoint,now);
  const envelope=exportTransparencyCheckpoint(source,participant,1);
  receiver.registerPolicyWitness(participant,"w1",pem(wrong.publicKey));
  receiver.createPolicyWitnessSet(participant,"exchange-v1",1,["w1"]);
  const wrongWitness=verifyExportedTransparencyCheckpoint(receiver,envelope,now); assert.equal(wrongWitness.valid,false); if(!wrongWitness.valid)assert.equal(wrongWitness.reason,"witness_verification_failed");
  receiver.close();

  const trustedReceiver=new SqliteSyncStore();
  trustedReceiver.registerPolicyWitness(participant,"w1",pem(key.publicKey));
  trustedReceiver.createPolicyWitnessSet(participant,"exchange-v1",1,["w1"]);
  const rollback=verifyExportedTransparencyCheckpoint(trustedReceiver,envelope,now,{sequence:2,entryHash:"c".repeat(64)}); assert.equal(rollback.valid,false); if(!rollback.valid)assert.equal(rollback.reason,"rollback_detected");
  const invalidLog=verifyExportedTransparencyCheckpoint(trustedReceiver,{...envelope,log_entries:[{...envelope.log_entries[0],entryHash:"d".repeat(64)}]},now); assert.equal(invalidLog.valid,false); if(!invalidLog.valid)assert.equal(invalidLog.reason,"invalid_log_proof");
  const conflict=verifyExportedTransparencyCheckpoint(trustedReceiver,envelope,now,{sequence:1,entryHash:"e".repeat(64)}); assert.equal(conflict.valid,false); if(!conflict.valid)assert.equal(conflict.reason,"trusted_head_conflict");
  trustedReceiver.close();source.close();
});
