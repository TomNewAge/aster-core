import type { KeyLike } from "node:crypto";
import { policySubjectDigest, signPolicyWitnessAttestation, verifyPolicyWitnessAttestation,
  type SignedPolicyWitnessAttestation } from "./policy-witness.js";
import { createMerkleInclusionProof, merkleRoot, verifyMerkleInclusionProof,
  type MerkleInclusionProof } from "./merkle-transparency.js";

export interface MerkleCheckpointStatement {
  schema:"aster-fep-merkle-checkpoint"; version:"0.1-alpha"; participant_id:string;
  tree_size:number; log_head_hash:string; merkle_root:string; issued_at:string; expires_at:string;
}
export interface SignedMerkleCheckpoint {
  statement:MerkleCheckpointStatement; witness_attestation:SignedPolicyWitnessAttestation;
}
export interface MerkleCheckpointStore {
  listPolicyTransparencyLog(participantId:string):Array<{sequence:number;entryHash:string}>;
  verifyPolicyTransparencyLog(participantId:string):{valid:boolean;entries:number;reason:string};
  getPolicyWitnessSet(participantId:string,version:string):{threshold:number;witnesses:Array<{witness_id:string;public_key_pem:string}>}|null;
}
export interface PortableMerkleInclusionProof {
  checkpoint:SignedMerkleCheckpoint;
  proof:MerkleInclusionProof;
}
const fields=["schema","version","participant_id","tree_size","log_head_hash","merkle_root","issued_at","expires_at"];
const hex=/^[a-f0-9]{64}$/;
function time(v:unknown):v is string{return typeof v==="string"&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString()===v;}
export function serializeMerkleCheckpoint(s:MerkleCheckpointStatement):string {
  if(!s||typeof s!=="object"||Object.keys(s).length!==fields.length||fields.some(k=>!Object.hasOwn(s,k))||
    s.schema!=="aster-fep-merkle-checkpoint"||s.version!=="0.1-alpha"||
    typeof s.participant_id!=="string"||!s.participant_id.trim()||
    !Number.isSafeInteger(s.tree_size)||s.tree_size<1||!hex.test(s.log_head_hash)||!hex.test(s.merkle_root)||
    !time(s.issued_at)||!time(s.expires_at)||Date.parse(s.expires_at)<=Date.parse(s.issued_at))
    throw new TypeError("invalid Merkle checkpoint statement");
  return JSON.stringify({schema:s.schema,version:s.version,participant_id:s.participant_id,tree_size:s.tree_size,
    log_head_hash:s.log_head_hash,merkle_root:s.merkle_root,issued_at:s.issued_at,expires_at:s.expires_at});
}
export function signMerkleCheckpoint(statement:MerkleCheckpointStatement,witnessSetVersion:string,
  witnesses:Array<{witness_id:string;private_key:KeyLike|string}>):SignedMerkleCheckpoint {
  const digest=policySubjectDigest(serializeMerkleCheckpoint(statement));
  return {statement,witness_attestation:signPolicyWitnessAttestation({
    schema:"aster-fep-policy-witness-attestation",version:"0.1-alpha",participant_id:statement.participant_id,
    witness_set_version:witnessSetVersion,subject_type:"transparency_checkpoint",subject_sha256:digest,
    issued_at:statement.issued_at,expires_at:statement.expires_at
  },witnesses)};
}
export function createSignedMerkleCheckpoint(store:MerkleCheckpointStore,participantId:string,witnessSetVersion:string,
  witnesses:Array<{witness_id:string;private_key:KeyLike|string}>,issuedAt:string,expiresAt:string):SignedMerkleCheckpoint {
  const logCheck=store.verifyPolicyTransparencyLog(participantId),entries=store.listPolicyTransparencyLog(participantId);
  if(!logCheck.valid||entries.length===0||logCheck.entries!==entries.length)throw new Error("transparency log is invalid or empty");
  const head=entries[entries.length-1];
  const statement:MerkleCheckpointStatement={schema:"aster-fep-merkle-checkpoint",version:"0.1-alpha",
    participant_id:participantId,tree_size:entries.length,log_head_hash:head.entryHash,
    merkle_root:merkleRoot(entries.map(e=>e.entryHash)),issued_at:issuedAt,expires_at:expiresAt};
  return signMerkleCheckpoint(statement,witnessSetVersion,witnesses);
}
export function createPortableMerkleInclusionProof(store:MerkleCheckpointStore,checkpoint:SignedMerkleCheckpoint,
  leafIndex:number):PortableMerkleInclusionProof {
  const s=checkpoint.statement,check=store.verifyPolicyTransparencyLog(s.participant_id),entries=store.listPolicyTransparencyLog(s.participant_id);
  if(!check.valid||entries.length!==s.tree_size||entries.at(-1)?.entryHash!==s.log_head_hash||
    merkleRoot(entries.map(e=>e.entryHash))!==s.merkle_root)throw new Error("checkpoint does not match the current local log");
  return {checkpoint,proof:createMerkleInclusionProof(entries.map(e=>e.entryHash),leafIndex)};
}
export type MerkleCheckpointVerification=
  | {valid:true;participantId:string;treeSize:number;logHeadHash:string;merkleRoot:string;witnessCount:number;threshold:number}
  | {valid:false;reason:"invalid_checkpoint"|"witness_verification_failed"|"invalid_inclusion_proof"};
export function verifySignedMerkleCheckpoint(store:Pick<MerkleCheckpointStore,"getPolicyWitnessSet">,
  checkpoint:SignedMerkleCheckpoint,now=new Date()):MerkleCheckpointVerification {
  try {
    const serialized=serializeMerkleCheckpoint(checkpoint.statement);
    const witness=verifyPolicyWitnessAttestation(store,checkpoint.witness_attestation,{
      participantId:checkpoint.statement.participant_id,subjectType:"transparency_checkpoint",
      subjectSha256:policySubjectDigest(serialized)},now);
    if(!witness.valid)return {valid:false,reason:"witness_verification_failed"};
    return {valid:true,participantId:checkpoint.statement.participant_id,treeSize:checkpoint.statement.tree_size,
      logHeadHash:checkpoint.statement.log_head_hash,merkleRoot:checkpoint.statement.merkle_root,
      witnessCount:witness.witnessCount,threshold:witness.threshold};
  }catch{return {valid:false,reason:"invalid_checkpoint"};}
}
export function verifyPortableMerkleInclusionProof(store:Pick<MerkleCheckpointStore,"getPolicyWitnessSet">,
  bundle:PortableMerkleInclusionProof,now=new Date()):MerkleCheckpointVerification {
  const checkpoint=verifySignedMerkleCheckpoint(store,bundle.checkpoint,now);
  if(!checkpoint.valid)return checkpoint;
  if(bundle.proof.tree_size!==checkpoint.treeSize||
    !verifyMerkleInclusionProof(bundle.proof,checkpoint.merkleRoot))
    return {valid:false,reason:"invalid_inclusion_proof"};
  return checkpoint;
}
