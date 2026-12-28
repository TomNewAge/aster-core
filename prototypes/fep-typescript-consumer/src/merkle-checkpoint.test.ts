import test from "node:test";
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { createSignedMerkleCheckpoint, createPortableMerkleInclusionProof,
  verifyPortableMerkleInclusionProof } from "./merkle-checkpoint.js";

const pem=(key:ReturnType<typeof generateKeyPairSync>["publicKey"])=>key.export({type:"spki",format:"pem"}).toString();
function addEntry(store:SqliteSyncStore,participant:string,sequence:number,previousHash:string) {
  const occurredAt=new Date(Date.UTC(2026,11,29,0,0,sequence)).toISOString(),subjectSha256=String(sequence).padStart(64,"a");
  const canonical=JSON.stringify({participant_id:participant,sequence,event_type:sequence===1?"policy_bootstrap":"policy_transition",
    subject_sha256:subjectSha256,occurred_at:occurredAt,previous_hash:previousHash});
  const entryHash=createHash("sha256").update(canonical).digest("hex");
  store.database.prepare("INSERT INTO fep_policy_transparency_log (participant_id,sequence,event_type,subject_sha256,occurred_at,previous_hash,entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?)")
    .run(participant,sequence,sequence===1?"policy_bootstrap":"policy_transition",subjectSha256,occurredAt,previousHash,entryHash);
  return entryHash;
}
test("signed Merkle checkpoint supports compact cross-node inclusion verification",()=>{
  const source=new SqliteSyncStore(),receiver=new SqliteSyncStore(),participant="participant:merkle";
  const key=generateKeyPairSync("ed25519"),id="witness-1";
  for(const store of [source,receiver]){store.registerPolicyWitness(participant,id,pem(key.publicKey));store.createPolicyWitnessSet(participant,"merkle-witnesses-v1",1,[id]);}
  let previous="0".repeat(64);for(let i=1;i<=13;i++)previous=addEntry(source,participant,i,previous);
  const witness=[{witness_id:id,private_key:key.privateKey}],checkpoint=createSignedMerkleCheckpoint(source,participant,
    "merkle-witnesses-v1",witness,"2026-12-29T01:00:00.000Z","2027-01-02T00:00:00.000Z");
  const bundle=createPortableMerkleInclusionProof(source,checkpoint,7),now=new Date("2026-12-29T02:00:00.000Z");
  assert.equal(verifyPortableMerkleInclusionProof(receiver,bundle,now).valid,true);
  assert.ok(bundle.proof.audit_path.length<=4);
  source.close();receiver.close();
});
test("rejects altered Merkle inclusion proof and untrusted witness keys",()=>{
  const source=new SqliteSyncStore(),receiver=new SqliteSyncStore(),participant="participant:merkle-negative";
  const key=generateKeyPairSync("ed25519"),wrong=generateKeyPairSync("ed25519"),id="witness-1";
  source.registerPolicyWitness(participant,id,pem(key.publicKey));source.createPolicyWitnessSet(participant,"merkle-v1",1,[id]);
  receiver.registerPolicyWitness(participant,id,pem(wrong.publicKey));receiver.createPolicyWitnessSet(participant,"merkle-v1",1,[id]);
  const head=addEntry(source,participant,1,"0".repeat(64));
  const checkpoint=createSignedMerkleCheckpoint(source,participant,"merkle-v1",[{witness_id:id,private_key:key.privateKey}],
    "2026-12-29T01:00:00.000Z","2027-01-02T00:00:00.000Z");
  const bundle=createPortableMerkleInclusionProof(source,checkpoint,0),now=new Date("2026-12-29T02:00:00.000Z");
  const untrusted=verifyPortableMerkleInclusionProof(receiver,bundle,now); assert.equal(untrusted.valid,false); if(!untrusted.valid)assert.equal(untrusted.reason,"witness_verification_failed");
  receiver.close();
  const trusted=new SqliteSyncStore();trusted.registerPolicyWitness(participant,id,pem(key.publicKey));trusted.createPolicyWitnessSet(participant,"merkle-v1",1,[id]);
  const altered=verifyPortableMerkleInclusionProof(trusted,{...bundle,proof:{...bundle.proof,leaf_hash:"f".repeat(64)}},now); assert.equal(altered.valid,false); if(!altered.valid)assert.equal(altered.reason,"invalid_inclusion_proof");
  assert.equal(bundle.proof.leaf_hash,head);
  source.close();trusted.close();
});
