import type { SignedMerkleCheckpoint } from "./merkle-checkpoint.js";
import { verifySignedMerkleCheckpoint } from "./merkle-checkpoint.js";
import { verifyMerkleConsistencyProof, type MerkleConsistencyProof } from "./merkle-transparency.js";

export interface TrustedMerkleHead {
  participantId:string; treeSize:number; logHeadHash:string; merkleRoot:string;
  checkpointJson:string; trustedAt:string;
}
export interface TrustedMerkleHeadStore {
  getTrustedMerkleHead(participantId:string):TrustedMerkleHead|null;
  acceptTrustedMerkleHead(input:{participantId:string;treeSize:number;logHeadHash:string;merkleRoot:string;
    checkpointJson:string;trustedAt:string;expectedPrevious:{treeSize:number;logHeadHash:string;merkleRoot:string}|null}):
    "accepted_genesis"|"accepted_extension"|"duplicate"|"concurrent_update";
  recordMerkleHeadEvent(input:{participantId:string;eventType:"rollback"|"fork"|"invalid_consistency";
    treeSize:number;logHeadHash:string;merkleRoot:string;previousTreeSize:number|null;
    previousMerkleRoot:string|null;observedAt:string;detail?:string}):void;
}
export type TrustedHeadResult =
 | {accepted:true;status:"accepted_genesis"|"accepted_extension"|"duplicate";head:TrustedMerkleHead}
 | {accepted:false;reason:"invalid_checkpoint"|"witness_verification_failed"|"rollback_detected"|"fork_detected"|"invalid_consistency_proof"|"concurrent_update";current:TrustedMerkleHead|null};

export function observeTrustedMerkleCheckpoint(
  store:TrustedMerkleHeadStore & {getPolicyWitnessSet(participantId:string,version:string):{threshold:number;witnesses:Array<{witness_id:string;public_key_pem:string}>}|null},
  checkpoint:SignedMerkleCheckpoint,
  consistencyProof:MerkleConsistencyProof|null,
  now=new Date()
):TrustedHeadResult {
  const verified=verifySignedMerkleCheckpoint(store,checkpoint,now);
  if(!verified.valid)return {accepted:false,reason:verified.reason==="witness_verification_failed"?
    "witness_verification_failed":"invalid_checkpoint",current:store.getTrustedMerkleHead(checkpoint?.statement?.participant_id ?? "")};
  const s=checkpoint.statement,participantId=s.participant_id,current=store.getTrustedMerkleHead(participantId);
  const observedAt=now.toISOString(),checkpointJson=JSON.stringify(checkpoint);
  const event=(eventType:"rollback"|"fork"|"invalid_consistency",detail:string):TrustedHeadResult=>{
    store.recordMerkleHeadEvent({participantId,eventType,treeSize:s.tree_size,logHeadHash:s.log_head_hash,
      merkleRoot:s.merkle_root,previousTreeSize:current?.treeSize??null,
      previousMerkleRoot:current?.merkleRoot??null,observedAt,detail});
    return {accepted:false,reason:eventType==="rollback"?"rollback_detected":
      eventType==="fork"?"fork_detected":"invalid_consistency_proof",current};
  };
  if(!current&&consistencyProof!==null)return event("invalid_consistency","genesis checkpoint must not include a consistency proof");
  if(current){
    if(s.tree_size<current.treeSize)return event("rollback","candidate tree is older than trusted head");
    if(s.tree_size===current.treeSize){
      if(s.merkle_root!==current.merkleRoot||s.log_head_hash!==current.logHeadHash)
        return event("fork","different root or log head at an already trusted tree size");
      return {accepted:true,status:"duplicate",head:current};
    }
    if(!consistencyProof||consistencyProof.old_tree_size!==current.treeSize||
      consistencyProof.new_tree_size!==s.tree_size||
      !verifyMerkleConsistencyProof(consistencyProof,current.merkleRoot,s.merkle_root))
      return event("invalid_consistency","candidate does not prove append-only extension of trusted head");
  }
  const status=store.acceptTrustedMerkleHead({participantId,treeSize:s.tree_size,logHeadHash:s.log_head_hash,
    merkleRoot:s.merkle_root,checkpointJson,trustedAt:observedAt,
    expectedPrevious:current?{treeSize:current.treeSize,logHeadHash:current.logHeadHash,merkleRoot:current.merkleRoot}:null});
  if(status==="concurrent_update")return {accepted:false,reason:"concurrent_update",current:store.getTrustedMerkleHead(participantId)};
  const head=store.getTrustedMerkleHead(participantId);
  if(!head)throw new Error("trusted Merkle head was not persisted");
  return {accepted:true,status,head};
}
