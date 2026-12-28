import { createHash, createPrivateKey, sign, type KeyLike } from "node:crypto";
import {
  policySubjectDigest,
  signPolicyWitnessAttestation,
  verifyPolicyWitnessAttestation,
  type PolicyWitnessStatement,
  type SignedPolicyWitnessAttestation
} from "./policy-witness.js";

export interface TransparencyCheckpointStatement {
  schema:"aster-fep-transparency-checkpoint";
  version:"0.1-alpha";
  participant_id:string;
  log_sequence:number;
  log_head_hash:string;
  issued_at:string;
  expires_at:string;
}
export interface SignedTransparencyCheckpoint {
  statement:TransparencyCheckpointStatement;
  witness_attestation:SignedPolicyWitnessAttestation;
}
export interface TransparencyLogHead {
  sequence:number; entryHash:string;
}
export interface TransparencyCheckpointStore {
  listPolicyTransparencyLog(participantId:string):Array<{sequence:number;entryHash:string}>;
  verifyPolicyTransparencyLog(participantId:string):{valid:boolean;entries:number;reason:string};
  getPolicyWitnessSet(participantId:string,version:string):{threshold:number;witnesses:Array<{witness_id:string;public_key_pem:string}>}|null;
  saveTransparencyCheckpoint(participantId:string,logSequence:number,logHeadHash:string,statementJson:string,
    attestationJson:string,createdAt?:string):{saved:boolean};
  getTransparencyCheckpoint(participantId:string,logSequence:number):{
    participantId:string;logSequence:number;logHeadHash:string;statementJson:string;attestationJson:string;createdAt:string
  }|null;
}
const fields=["schema","version","participant_id","log_sequence","log_head_hash","issued_at","expires_at"];
function canonicalTime(value:unknown):value is string {
  return typeof value==="string"&&Number.isFinite(Date.parse(value))&&new Date(value).toISOString()===value;
}
export function serializeTransparencyCheckpoint(s:TransparencyCheckpointStatement):string {
  if(!s||typeof s!=="object"||Array.isArray(s)||Object.keys(s).length!==fields.length||fields.some(k=>!Object.hasOwn(s,k))||
    s.schema!=="aster-fep-transparency-checkpoint"||s.version!=="0.1-alpha"||
    typeof s.participant_id!=="string"||!s.participant_id.trim()||
    !Number.isSafeInteger(s.log_sequence)||s.log_sequence<1||!/^[a-f0-9]{64}$/.test(s.log_head_hash)||
    !canonicalTime(s.issued_at)||!canonicalTime(s.expires_at)||Date.parse(s.expires_at)<=Date.parse(s.issued_at))
    throw new TypeError("invalid transparency checkpoint statement");
  return JSON.stringify({schema:s.schema,version:s.version,participant_id:s.participant_id,
    log_sequence:s.log_sequence,log_head_hash:s.log_head_hash,issued_at:s.issued_at,expires_at:s.expires_at});
}
export function signTransparencyCheckpoint(statement:TransparencyCheckpointStatement,witnessSetVersion:string,
  witnesses:Array<{witness_id:string;private_key:KeyLike|string}>):SignedTransparencyCheckpoint {
  const serialized=serializeTransparencyCheckpoint(statement);
  const witnessStatement:PolicyWitnessStatement={
    schema:"aster-fep-policy-witness-attestation",version:"0.1-alpha",participant_id:statement.participant_id,
    witness_set_version:witnessSetVersion,subject_type:"transparency_checkpoint",
    subject_sha256:policySubjectDigest(serialized),issued_at:statement.issued_at,expires_at:statement.expires_at
  };
  return {statement,witness_attestation:signPolicyWitnessAttestation(witnessStatement,witnesses)};
}
export type TransparencyCheckpointVerification=
  | {valid:true;sequence:number;headHash:string;witnessCount:number;threshold:number}
  | {valid:false;reason:"invalid_statement"|"invalid_log"|"log_head_mismatch"|"witness_verification_failed";witnessReason?:string};
export function verifyTransparencyCheckpoint(store:Pick<TransparencyCheckpointStore,
  "listPolicyTransparencyLog"|"verifyPolicyTransparencyLog"|"getPolicyWitnessSet">,
  checkpoint:SignedTransparencyCheckpoint,now=new Date()):TransparencyCheckpointVerification {
  let serialized:string;
  try {
    serialized=serializeTransparencyCheckpoint(checkpoint.statement);
    if(!(now instanceof Date)||!Number.isFinite(now.getTime())||!checkpoint.witness_attestation)return {valid:false,reason:"invalid_statement"};
  } catch{return {valid:false,reason:"invalid_statement"};}
  const s=checkpoint.statement,logResult=store.verifyPolicyTransparencyLog(s.participant_id);
  if(!logResult.valid)return {valid:false,reason:"invalid_log"};
  const log=store.listPolicyTransparencyLog(s.participant_id),head=log[log.length-1];
  if(!head||head.sequence!==s.log_sequence||head.entryHash!==s.log_head_hash)return {valid:false,reason:"log_head_mismatch"};
  const witness=verifyPolicyWitnessAttestation(store,checkpoint.witness_attestation,
    {participantId:s.participant_id,subjectType:"transparency_checkpoint",subjectSha256:policySubjectDigest(serialized)},now);
  if(!witness.valid)return {valid:false,reason:"witness_verification_failed",witnessReason:witness.reason};
  return {valid:true,sequence:s.log_sequence,headHash:s.log_head_hash,witnessCount:witness.witnessCount,threshold:witness.threshold};
}
export function persistTransparencyCheckpoint(store:TransparencyCheckpointStore,checkpoint:SignedTransparencyCheckpoint,
  now=new Date()):{saved:boolean;verification:TransparencyCheckpointVerification} {
  const verification=verifyTransparencyCheckpoint(store,checkpoint,now);
  if(!verification.valid)throw new Error("transparency checkpoint verification failed: "+verification.reason);
  const serialized=serializeTransparencyCheckpoint(checkpoint.statement);
  const attestationJson=JSON.stringify(checkpoint.witness_attestation);
  const saved=store.saveTransparencyCheckpoint(checkpoint.statement.participant_id,checkpoint.statement.log_sequence,
    checkpoint.statement.log_head_hash,serialized,attestationJson,now.toISOString()).saved;
  return {saved,verification};
}
export function verifyPersistedTransparencyCheckpoint(store:TransparencyCheckpointStore,participantId:string,
  sequence:number,now=new Date()):TransparencyCheckpointVerification {
  const row=store.getTransparencyCheckpoint(participantId,sequence);
  if(!row)return {valid:false,reason:"invalid_statement"};
  try {
    const statement=JSON.parse(row.statementJson) as TransparencyCheckpointStatement;
    const witness_attestation=JSON.parse(row.attestationJson) as SignedPolicyWitnessAttestation;
    if(statement.participant_id!==participantId||statement.log_sequence!==sequence||statement.log_head_hash!==row.logHeadHash)
      return {valid:false,reason:"invalid_statement"};
    return verifyTransparencyCheckpoint(store,{statement,witness_attestation},now);
  } catch{return {valid:false,reason:"invalid_statement"};}
}
