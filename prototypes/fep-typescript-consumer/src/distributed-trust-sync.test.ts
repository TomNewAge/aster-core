import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { SqliteSyncStore } from "./sqlite-store.js";
import { createDistributedTrustMessage, receiveDistributedTrustMessage } from "./distributed-trust-sync.js";
import { createSignedMerkleCheckpoint } from "./merkle-checkpoint.js";
import { createMerkleConsistencyProof } from "./merkle-transparency.js";
import { createHash } from "node:crypto";
const digest=(v:string)=>createHash("sha256").update(v).digest("hex");
const pem=(key:ReturnType<typeof generateKeyPairSync>["publicKey"])=>key.export({type:"spki",format:"pem"}).toString();
function seed(store:SqliteSyncStore,id:string,count:number,previous="0".repeat(64)){
 const start=store.listPolicyTransparencyLog(id).length+1;
 for(let n=start;n<start+count;n++){const at=new Date(Date.UTC(2026,11,29,0,0,n)).toISOString(),subject=digest(id+n),type=n===1?"policy_bootstrap":"policy_transition";
 const entry=digest(JSON.stringify({participant_id:id,sequence:n,event_type:type,subject_sha256:subject,occurred_at:at,previous_hash:previous}));
 store.database.prepare("INSERT INTO fep_policy_transparency_log (participant_id,sequence,event_type,subject_sha256,occurred_at,previous_hash,entry_hash) VALUES (?,?,?,?,?,?,?)").run(id,n,type,subject,at,previous,entry);previous=entry;}
}
function setup(store:SqliteSyncStore,id:string,publicKey?:string){const key=generateKeyPairSync("ed25519");store.registerPolicyWitness(id,"w",publicKey??pem(key.publicKey));store.createPolicyWitnessSet(id,"wset",1,["w"]);return key;}
function checkpoint(store:SqliteSyncStore,id:string,key:ReturnType<typeof generateKeyPairSync>,at:string){return createSignedMerkleCheckpoint(store,id,"wset",[{witness_id:"w",private_key:key.privateKey}],at,"2027-01-02T00:00:00.000Z");}
test("two nodes exchange a signed genesis checkpoint and an append-only extension",()=>{
 const sender=new SqliteSyncStore(),receiver=new SqliteSyncStore(),id="origin:A",recipient="node:B",key=setup(sender,id);setup(receiver,id,pem(key.publicKey));
 seed(sender,id,3);const first=checkpoint(sender,id,key,"2026-12-29T01:00:00.000Z");
 const m1=createDistributedTrustMessage({messageId:"msg-1",senderParticipantId:id,recipientParticipantId:recipient,sentAt:"2026-12-29T01:01:00.000Z",checkpoint:first,consistencyProof:null});
 assert.equal(receiveDistributedTrustMessage(receiver,m1,recipient,new Date("2026-12-29T01:02:00.000Z")).accepted,true);
 seed(sender,id,2,sender.listPolicyTransparencyLog(id).at(-1)!.entryHash);const second=checkpoint(sender,id,key,"2026-12-29T02:00:00.000Z");
 const hashes=sender.listPolicyTransparencyLog(id).map(x=>x.entryHash),proof=createMerkleConsistencyProof(hashes,3);
 const m2=createDistributedTrustMessage({messageId:"msg-2",senderParticipantId:id,recipientParticipantId:recipient,sentAt:"2026-12-29T02:01:00.000Z",checkpoint:second,consistencyProof:proof});
 assert.equal(receiveDistributedTrustMessage(receiver,m2,recipient,new Date("2026-12-29T02:02:00.000Z")).accepted,true);
 assert.equal(receiver.getTrustedMerkleHead(id)?.treeSize,5);sender.close();receiver.close();
});
test("receiver rejects wrong recipient, sender mismatch, tampered proof and witness failure",()=>{
 const sender=new SqliteSyncStore(),receiver=new SqliteSyncStore(),id="origin:negative",recipient="node:receiver",key=setup(sender,id);setup(receiver,id,pem(key.publicKey));
 seed(sender,id,4);const cp=checkpoint(sender,id,key,"2026-12-29T01:00:00.000Z");
 const base=createDistributedTrustMessage({messageId:"neg-1",senderParticipantId:id,recipientParticipantId:recipient,sentAt:"2026-12-29T01:01:00.000Z",checkpoint:cp,consistencyProof:null});
 const wrongRecipient=receiveDistributedTrustMessage(receiver,base,"node:other"); assert.equal(wrongRecipient.accepted,false); if(!wrongRecipient.accepted)assert.equal(wrongRecipient.reason,"wrong_recipient");
 const senderMismatch=receiveDistributedTrustMessage(receiver,{...base,sender_participant_id:"origin:spoof"},recipient); assert.equal(senderMismatch.accepted,false); if(!senderMismatch.accepted)assert.equal(senderMismatch.reason,"sender_mismatch");
 const witnessFailure=receiveDistributedTrustMessage(receiver,base,recipient,new Date("2027-01-03T00:00:00.000Z")); assert.equal(witnessFailure.accepted,false); if(!witnessFailure.accepted)assert.equal(witnessFailure.reason,"witness_verification_failed");
 const wrong={...base,consistency_proof:{old_tree_size:2,new_tree_size:4,proof:[digest("bad")]}};
 const invalidProof=receiveDistributedTrustMessage(receiver,wrong,recipient,new Date("2026-12-29T01:00:00.000Z")); assert.equal(invalidProof.accepted,false); if(!invalidProof.accepted)assert.equal(invalidProof.reason,"invalid_consistency_proof");
 sender.close();receiver.close();
});
test("message factory rejects mismatched sender and malformed timestamps",()=>{
 const store=new SqliteSyncStore(),id="origin:factory",key=setup(store,id);seed(store,id,1);
 const cp=checkpoint(store,id,key,"2026-12-29T01:00:00.000Z");
 assert.throws(()=>createDistributedTrustMessage({messageId:"x",senderParticipantId:"wrong",recipientParticipantId:"n",sentAt:"2026-12-29T01:01:00.000Z",checkpoint:cp,consistencyProof:null}),TypeError);
 assert.throws(()=>createDistributedTrustMessage({messageId:"x",senderParticipantId:id,recipientParticipantId:"n",sentAt:"yesterday",checkpoint:cp,consistencyProof:null}),TypeError);
 store.close();
});
