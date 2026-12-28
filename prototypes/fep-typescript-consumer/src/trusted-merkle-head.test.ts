import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { createSignedMerkleCheckpoint, signMerkleCheckpoint } from "./merkle-checkpoint.js";
import { createMerkleConsistencyProof, merkleRoot } from "./merkle-transparency.js";
import { observeTrustedMerkleCheckpoint } from "./trusted-merkle-head.js";

const pem=(key:ReturnType<typeof generateKeyPairSync>["publicKey"])=>key.export({type:"spki",format:"pem"}).toString();
const digest=(s:string)=>createHash("sha256").update(s).digest("hex");
function append(store:SqliteSyncStore,participant:string,count:number,previous="0".repeat(64)) {
  const start=store.listPolicyTransparencyLog(participant).length+1;
  for(let offset=0;offset<count;offset++) {
    const sequence=start+offset;
    const occurredAt=new Date(Date.UTC(2026,11,29,0,0,sequence)).toISOString();
    const subjectSha256=digest(participant+"-"+sequence);
    const eventType=sequence===1?"policy_bootstrap":"policy_transition";
    const canonical=JSON.stringify({participant_id:participant,sequence,event_type:eventType,
      subject_sha256:subjectSha256,occurred_at:occurredAt,previous_hash:previous});
    const entryHash=digest(canonical);
    store.database.prepare("INSERT INTO fep_policy_transparency_log (participant_id,sequence,event_type,subject_sha256,occurred_at,previous_hash,entry_hash) VALUES (?,?,?,?,?,?,?)")
      .run(participant,sequence,eventType,subjectSha256,occurredAt,previous,entryHash);
    previous=entryHash;
  }
}
function checkpoint(store:SqliteSyncStore,participant:string,key:ReturnType<typeof generateKeyPairSync>,now:string) {
  return createSignedMerkleCheckpoint(store,participant,"trust-witness-v1",
    [{witness_id:"w1",private_key:key.privateKey}],now,"2027-01-02T00:00:00.000Z");
}
test("trusted head registry accepts genesis then a proven append-only extension",()=>{
  const store=new SqliteSyncStore(),participant="participant:trusted-head",key=generateKeyPairSync("ed25519");
  store.registerPolicyWitness(participant,"w1",pem(key.publicKey));
  store.createPolicyWitnessSet(participant,"trust-witness-v1",1,["w1"]);
  append(store,participant,4);
  const first=checkpoint(store,participant,key,"2026-12-29T01:00:00.000Z");
  const genesis=observeTrustedMerkleCheckpoint(store,first,null,new Date("2026-12-29T01:01:00.000Z"));
  assert.equal(genesis.accepted,true);
  append(store,participant,3,store.listPolicyTransparencyLog(participant).at(-1)!.entryHash);
  const second=checkpoint(store,participant,key,"2026-12-29T02:00:00.000Z");
  const hashes=store.listPolicyTransparencyLog(participant).map(e=>e.entryHash);
  const proof=createMerkleConsistencyProof(hashes,4);
  const extension=observeTrustedMerkleCheckpoint(store,second,proof,new Date("2026-12-29T02:01:00.000Z"));
  assert.equal(extension.accepted,true);
  assert.equal(store.getTrustedMerkleHead(participant)?.treeSize,7);
  assert.deepEqual(store.listMerkleHeadEvents(participant).map(e=>e.eventType),["accepted_extension","accepted_genesis"]);
  store.close();
});
test("trusted head rejects rollback, same-size fork and invalid consistency proof",()=>{
  const store=new SqliteSyncStore(),participant="participant:trusted-negative",key=generateKeyPairSync("ed25519");
  store.registerPolicyWitness(participant,"w1",pem(key.publicKey));
  store.createPolicyWitnessSet(participant,"trust-witness-v1",1,["w1"]);
  append(store,participant,5);
  const first=checkpoint(store,participant,key,"2026-12-29T01:00:00.000Z");
  observeTrustedMerkleCheckpoint(store,first,null,new Date("2026-12-29T01:01:00.000Z"));
  const entries=store.listPolicyTransparencyLog(participant);
  const rollbackStatement={...first.statement,tree_size:4,log_head_hash:entries[3].entryHash,
    merkle_root:merkleRoot(entries.slice(0,4).map(e=>e.entryHash))};
  const rollback=signMerkleCheckpoint(rollbackStatement,"trust-witness-v1",
    [{witness_id:"w1",private_key:key.privateKey}]);
  const rollbackResult=observeTrustedMerkleCheckpoint(store,rollback,null,new Date("2026-12-29T01:02:00.000Z")); assert.equal(rollbackResult.accepted,false); if(!rollbackResult.accepted)assert.equal(rollbackResult.reason,"rollback_detected");
  const forkStatement={...first.statement,merkle_root:digest("different-root")};
  const fork=signMerkleCheckpoint(forkStatement,"trust-witness-v1",
    [{witness_id:"w1",private_key:key.privateKey}]);
  const forkResult=observeTrustedMerkleCheckpoint(store,fork,null,new Date("2026-12-29T01:03:00.000Z")); assert.equal(forkResult.accepted,false); if(!forkResult.accepted)assert.equal(forkResult.reason,"fork_detected");
  append(store,participant,2,store.listPolicyTransparencyLog(participant).at(-1)!.entryHash);
  const extended=checkpoint(store,participant,key,"2026-12-29T02:00:00.000Z");
  const badProof={old_tree_size:5,new_tree_size:7,proof:[digest("wrong-proof")]};
  const proofResult=observeTrustedMerkleCheckpoint(store,extended,badProof,new Date("2026-12-29T02:01:00.000Z")); assert.equal(proofResult.accepted,false); if(!proofResult.accepted)assert.equal(proofResult.reason,"invalid_consistency_proof");
  assert.deepEqual(store.listMerkleHeadEvents(participant).map(e=>e.eventType).slice(0,3),
    ["invalid_consistency","fork","rollback"]);
  store.close();
});
test("trusted head persists in SQLite and rejects stale concurrent expectations",()=>{
  const store=new SqliteSyncStore(),participant="participant:trusted-persist",key=generateKeyPairSync("ed25519");
  store.registerPolicyWitness(participant,"w1",pem(key.publicKey));
  store.createPolicyWitnessSet(participant,"trust-witness-v1",1,["w1"]);
  append(store,participant,1);
  const first=checkpoint(store,participant,key,"2026-12-29T01:00:00.000Z");
  assert.equal(observeTrustedMerkleCheckpoint(store,first,null,new Date("2026-12-29T01:01:00.000Z")).accepted,true);
  const current=store.getTrustedMerkleHead(participant)!;
  assert.equal(store.acceptTrustedMerkleHead({participantId:participant,treeSize:2,logHeadHash:digest("h"),merkleRoot:digest("r"),
    checkpointJson:"{}",trustedAt:"2026-12-29T02:00:00.000Z",
    expectedPrevious:{treeSize:0,logHeadHash:digest("stale-head"),merkleRoot:digest("stale")}}),"concurrent_update");
  assert.equal(store.getTrustedMerkleHead(participant)?.merkleRoot,current.merkleRoot);
  store.close();
});
