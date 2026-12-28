import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { persistTransparencyCheckpoint, signTransparencyCheckpoint, verifyPersistedTransparencyCheckpoint,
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
  assert.equal(verifyTransparencyCheckpoint(store,{...checkpoint,statement:{...statement,log_head_hash:"b".repeat(64)}},now).reason,"log_head_mismatch");
  assert.equal(verifyTransparencyCheckpoint(store,{...checkpoint,witness_attestation:{...checkpoint.witness_attestation,signatures:[]}},now).reason,"witness_verification_failed");
  persistTransparencyCheckpoint(store,checkpoint,now);
  store.database.prepare("UPDATE fep_policy_transparency_log SET occurred_at=? WHERE participant_id=? AND sequence=1")
    .run("2026-12-29T03:00:00.000Z",participant);
  assert.equal(verifyPersistedTransparencyCheckpoint(store,participant,1,now).reason,"invalid_log");
  store.close();
});
