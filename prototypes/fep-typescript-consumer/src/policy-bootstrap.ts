import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyLike } from "node:crypto";
import { digestRecoveryPolicy, type StoredRecoveryPolicy } from "./policy-governance.js";
import { verifyPolicyWitnessAttestation, type SignedPolicyWitnessAttestation } from "./policy-witness.js";

export interface RecoveryPolicyBootstrapStatement {
  schema:"aster-fep-recovery-policy-bootstrap";
  version:"0.1-alpha";
  participant_id:string;
  policy_version:string;
  policy_sha256:string;
  issued_at:string;
  expires_at:string;
}
export interface SignedRecoveryPolicyBootstrap {
  statement:RecoveryPolicyBootstrapStatement;
  approvals:Array<{authority_id:string;signature:string}>;
}
const fields=["schema","version","participant_id","policy_version","policy_sha256","issued_at","expires_at"];
function canonicalTime(value:string):boolean{return typeof value==="string"&&Number.isFinite(Date.parse(value))&&new Date(value).toISOString()===value;}
export function serializeRecoveryPolicyBootstrap(s:RecoveryPolicyBootstrapStatement):string {
  if(!s||typeof s!=="object"||Object.keys(s).length!==fields.length||fields.some(k=>!Object.hasOwn(s,k)))throw new TypeError("bootstrap statement has missing or unknown fields");
  if(s.schema!=="aster-fep-recovery-policy-bootstrap"||s.version!=="0.1-alpha"||
    typeof s.participant_id!=="string"||!s.participant_id.trim()||
    typeof s.policy_version!=="string"||!/^[A-Za-z0-9._:-]{1,128}$/.test(s.policy_version)||
    typeof s.policy_sha256!=="string"||!/^[a-f0-9]{64}$/.test(s.policy_sha256)||
    !canonicalTime(s.issued_at)||!canonicalTime(s.expires_at)||Date.parse(s.expires_at)<=Date.parse(s.issued_at))
    throw new TypeError("invalid bootstrap statement");
  return JSON.stringify({schema:s.schema,version:s.version,participant_id:s.participant_id,policy_version:s.policy_version,
    policy_sha256:s.policy_sha256,issued_at:s.issued_at,expires_at:s.expires_at});
}
export function signRecoveryPolicyBootstrap(statement:RecoveryPolicyBootstrapStatement,
  approvals:Array<{authority_id:string;private_key:KeyLike|string}>):SignedRecoveryPolicyBootstrap {
  const payload=Buffer.from(serializeRecoveryPolicyBootstrap(statement),"utf8"),seen=new Set<string>();
  return {statement,approvals:approvals.map(a=>{
    if(!/^[A-Za-z0-9._:-]{1,128}$/.test(a.authority_id)||seen.has(a.authority_id))throw new TypeError("duplicate or invalid bootstrap authority");
    seen.add(a.authority_id);
    const key=typeof a.private_key==="string"||Buffer.isBuffer(a.private_key)?createPrivateKey(a.private_key):a.private_key;
    if(key.asymmetricKeyType!=="ed25519")throw new TypeError("bootstrap approvals require Ed25519");
    return {authority_id:a.authority_id,signature:sign(null,payload,key).toString("base64url")};
  })};
}
export function verifyRecoveryPolicyBootstrap(
  store:{getRecoveryPolicy(participantId:string,version:string):StoredRecoveryPolicy|null;getActiveRecoveryPolicyVersion(participantId:string):string|null},
  bootstrap:SignedRecoveryPolicyBootstrap,now=new Date()
):{valid:true;approvalCount:number;threshold:number}|{valid:false;reason:"invalid_statement"|"policy_not_found"|"already_initialized"|"not_yet_valid"|"expired"|"policy_digest_mismatch"|"insufficient_approvals"} {
  let payload:string;
  try{payload=serializeRecoveryPolicyBootstrap(bootstrap.statement);if(!(now instanceof Date)||!Number.isFinite(now.getTime())||!Array.isArray(bootstrap.approvals))return {valid:false,reason:"invalid_statement"};}
  catch{return {valid:false,reason:"invalid_statement"};}
  const s=bootstrap.statement,policy=store.getRecoveryPolicy(s.participant_id,s.policy_version);
  if(!policy)return {valid:false,reason:"policy_not_found"};
  if(store.getActiveRecoveryPolicyVersion(s.participant_id)!==null)return {valid:false,reason:"already_initialized"};
  if(now.getTime()<Date.parse(s.issued_at))return {valid:false,reason:"not_yet_valid"};
  if(now.getTime()>=Date.parse(s.expires_at))return {valid:false,reason:"expired"};
  if(digestRecoveryPolicy(policy)!==s.policy_sha256)return {valid:false,reason:"policy_digest_mismatch"};
  const keys=new Map(policy.authorities.map(a=>[a.authority_id,a.public_key_pem])),counted=new Set<string>();
  for(const a of bootstrap.approvals){
    const pem=keys.get(a.authority_id);
    if(!pem||counted.has(a.authority_id)||typeof a.signature!=="string"||!/^[A-Za-z0-9_-]+$/.test(a.signature))continue;
    try{const key=createPublicKey(pem);if(key.asymmetricKeyType==="ed25519"&&verify(null,Buffer.from(payload),key,Buffer.from(a.signature,"base64url")))counted.add(a.authority_id);}catch{/* invalid signature */}
  }
  if(counted.size<policy.threshold)return {valid:false,reason:"insufficient_approvals"};
  return {valid:true,approvalCount:counted.size,threshold:policy.threshold};
}
export function applyRecoveryPolicyBootstrap(
  store:{getRecoveryPolicy(participantId:string,version:string):StoredRecoveryPolicy|null;getActiveRecoveryPolicyVersion(participantId:string):string|null;
    getPolicyWitnessSet(participantId:string,version:string):{threshold:number;witnesses:Array<{witness_id:string;public_key_pem:string}>}|null;
    initializeRecoveryPolicyHead(participantId:string,policyVersion:string,bootstrapSha256:string,activatedAt:string):{applied:boolean}},
  bootstrap:SignedRecoveryPolicyBootstrap,witnesses:SignedPolicyWitnessAttestation,now=new Date()
):{applied:boolean;bootstrapSha256:string}{
  const result=verifyRecoveryPolicyBootstrap(store,bootstrap,now);
  if(!result.valid)throw new Error("recovery policy bootstrap verification failed: "+result.reason);
  const serialized=serializeRecoveryPolicyBootstrap(bootstrap.statement);
  const digest=createHash("sha256").update(serialized,"utf8").digest("hex");
  const witnessResult=verifyPolicyWitnessAttestation(store,witnesses,
    {participantId:bootstrap.statement.participant_id,subjectType:"policy_bootstrap",subjectSha256:digest},now);
  if(!witnessResult.valid)throw new Error("policy bootstrap witness verification failed: "+witnessResult.reason);
  return {...store.initializeRecoveryPolicyHead(bootstrap.statement.participant_id,bootstrap.statement.policy_version,digest,now.toISOString()),bootstrapSha256:digest};
}
