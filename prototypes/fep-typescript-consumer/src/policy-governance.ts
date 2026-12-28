import { createHash, createPrivateKey, createPublicKey, sign as signBytes, verify as verifyBytes, type KeyLike } from "node:crypto";
import { verifyPolicyWitnessAttestation, type SignedPolicyWitnessAttestation } from "./policy-witness.js";

export interface PolicyAuthority { authority_id: string; public_key_pem: string }
export interface StoredRecoveryPolicy { threshold: number; authorities: PolicyAuthority[]; createdAt: string }
export interface RecoveryPolicyTransitionStatement {
  schema: "aster-fep-recovery-policy-transition";
  version: "0.1-alpha";
  participant_id: string;
  from_policy_version: string;
  to_policy_version: string;
  target_policy_sha256: string;
  issued_at: string;
  effective_at: string;
  expires_at: string;
}
export interface SignedRecoveryPolicyTransition {
  statement: RecoveryPolicyTransitionStatement;
  approvals: Array<{ authority_id: string; signature: string }>;
}
export type PolicyTransitionVerification =
  | { valid: true; reason: "valid"; participantId: string; fromVersion: string; toVersion: string; approvalCount: number; threshold: number }
  | { valid: false; reason: "invalid_statement" | "policy_not_found" | "stale_policy_head" | "invalid_time_window" | "not_yet_valid" | "not_yet_effective" | "expired" | "target_policy_digest_mismatch" | "insufficient_approvals" };

const FIELDS=["schema","version","participant_id","from_policy_version","to_policy_version","target_policy_sha256","issued_at","effective_at","expires_at"];
function validVersion(value: unknown): value is string { return typeof value==="string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value); }
function time(field:string,value:unknown): asserts value is string {
  if(typeof value!=="string"||!Number.isFinite(Date.parse(value))||new Date(value).toISOString()!==value) throw new TypeError(field+" must be canonical UTC");
}
export function serializeRecoveryPolicyTransition(s:RecoveryPolicyTransitionStatement):string {
  if(!s||typeof s!=="object"||Array.isArray(s)||Object.keys(s).length!==FIELDS.length||FIELDS.some(f=>!Object.hasOwn(s,f))) throw new TypeError("policy transition has missing or unknown fields");
  if(s.schema!=="aster-fep-recovery-policy-transition"||s.version!=="0.1-alpha") throw new TypeError("unsupported policy transition schema");
  if(typeof s.participant_id!=="string"||!s.participant_id.trim()||!validVersion(s.from_policy_version)||!validVersion(s.to_policy_version)||s.from_policy_version===s.to_policy_version) throw new TypeError("policy transition identifiers are invalid");
  if(typeof s.target_policy_sha256!=="string"||!/^[a-f0-9]{64}$/.test(s.target_policy_sha256)) throw new TypeError("target policy digest is invalid");
  time("issued_at",s.issued_at);time("effective_at",s.effective_at);time("expires_at",s.expires_at);
  if(Date.parse(s.effective_at)<Date.parse(s.issued_at)||Date.parse(s.expires_at)<=Date.parse(s.effective_at)) throw new TypeError("invalid policy transition time window");
  return JSON.stringify({schema:s.schema,version:s.version,participant_id:s.participant_id,from_policy_version:s.from_policy_version,
    to_policy_version:s.to_policy_version,target_policy_sha256:s.target_policy_sha256,issued_at:s.issued_at,effective_at:s.effective_at,expires_at:s.expires_at});
}
export function digestRecoveryPolicy(policy:StoredRecoveryPolicy):string {
  if(!Number.isInteger(policy.threshold)||policy.threshold<1||policy.threshold>policy.authorities.length||new Set(policy.authorities.map(a=>a.authority_id)).size!==policy.authorities.length) throw new TypeError("invalid recovery policy");
  const normalized=[...policy.authorities].sort((a,b)=>a.authority_id.localeCompare(b.authority_id))
    .map(a=>({authority_id:a.authority_id,public_key_pem:a.public_key_pem}));
  return createHash("sha256").update(JSON.stringify({threshold:policy.threshold,authorities:normalized}),"utf8").digest("hex");
}
export function signRecoveryPolicyTransition(statement:RecoveryPolicyTransitionStatement,
  approvals:Array<{authority_id:string;private_key:KeyLike|string}>):SignedRecoveryPolicyTransition {
  const payload=Buffer.from(serializeRecoveryPolicyTransition(statement),"utf8"),seen=new Set<string>();
  const signatures=approvals.map(item=>{
    if(!validVersion(item.authority_id)||seen.has(item.authority_id)) throw new TypeError("approval authority IDs must be unique");
    seen.add(item.authority_id);
    const key=typeof item.private_key==="string"||Buffer.isBuffer(item.private_key)?createPrivateKey(item.private_key):item.private_key;
    if(key.asymmetricKeyType!=="ed25519") throw new TypeError("policy approvals require Ed25519 keys");
    return {authority_id:item.authority_id,signature:signBytes(null,payload,key).toString("base64url")};
  });
  return {statement,approvals:signatures};
}
export function verifyRecoveryPolicyTransition(
  store:{getRecoveryPolicy(participantId:string,version:string):StoredRecoveryPolicy|null;getActiveRecoveryPolicyVersion(participantId:string):string|null},
  transition:SignedRecoveryPolicyTransition,now=new Date()
):PolicyTransitionVerification {
  let payload:string;
  try {
    payload=serializeRecoveryPolicyTransition(transition.statement);
    if(!(now instanceof Date)||!Number.isFinite(now.getTime())||!Array.isArray(transition.approvals)) return {valid:false,reason:"invalid_statement"};
  } catch{return {valid:false,reason:"invalid_statement"};}
  const s=transition.statement;
  const oldPolicy=store.getRecoveryPolicy(s.participant_id,s.from_policy_version);
  const targetPolicy=store.getRecoveryPolicy(s.participant_id,s.to_policy_version);
  if(!oldPolicy||!targetPolicy)return {valid:false,reason:"policy_not_found"};
  if(store.getActiveRecoveryPolicyVersion(s.participant_id)!==s.from_policy_version)return {valid:false,reason:"stale_policy_head"};
  if(Date.parse(s.effective_at)<Date.parse(s.issued_at)||Date.parse(s.expires_at)<=Date.parse(s.effective_at))return {valid:false,reason:"invalid_time_window"};
  if(now.getTime()<Date.parse(s.issued_at))return {valid:false,reason:"not_yet_valid"};
  if(now.getTime()<Date.parse(s.effective_at))return {valid:false,reason:"not_yet_effective"};
  if(now.getTime()>=Date.parse(s.expires_at))return {valid:false,reason:"expired"};
  if(digestRecoveryPolicy(targetPolicy)!==s.target_policy_sha256)return {valid:false,reason:"target_policy_digest_mismatch"};
  const keys=new Map(oldPolicy.authorities.map(a=>[a.authority_id,a.public_key_pem])),counted=new Set<string>();
  for(const approval of transition.approvals){
    if(counted.has(approval.authority_id))continue;
    const pem=keys.get(approval.authority_id);
    if(!pem||typeof approval.signature!=="string"||!/^[A-Za-z0-9_-]+$/.test(approval.signature))continue;
    try{const key=(awaitlessPublicKey(pem));if(verifyBytes(null,Buffer.from(payload,"utf8"),key,Buffer.from(approval.signature,"base64url")))counted.add(approval.authority_id);}catch{/* invalid approval */}
  }
  if(counted.size<oldPolicy.threshold)return {valid:false,reason:"insufficient_approvals"};
  return {valid:true,reason:"valid",participantId:s.participant_id,fromVersion:s.from_policy_version,toVersion:s.to_policy_version,approvalCount:counted.size,threshold:oldPolicy.threshold};
}
function awaitlessPublicKey(pem:string){const key=createPublicKey(pem);if(key.asymmetricKeyType!=="ed25519")throw new TypeError("authority key must be Ed25519");return key;}

export function applyRecoveryPolicyTransition(
  store:{
    getRecoveryPolicy(participantId:string,version:string):StoredRecoveryPolicy|null;
    getActiveRecoveryPolicyVersion(participantId:string):string|null;
    activateRecoveryPolicyTransition(participantId:string,fromVersion:string,toVersion:string,transitionSha256:string,
      effectiveAt:string,appliedAt?:string):{applied:boolean;transitionSha256:string};
    getPolicyWitnessSet(participantId:string,version:string):{threshold:number;witnesses:Array<{witness_id:string;public_key_pem:string}>}|null;
  },
  transition:SignedRecoveryPolicyTransition,witnesses:SignedPolicyWitnessAttestation,
  now=new Date()
):{applied:boolean;transitionSha256:string}{
  const result=verifyRecoveryPolicyTransition(store,transition,now);
  if(!result.valid)throw new Error("policy transition verification failed: "+result.reason);
  const payload=serializeRecoveryPolicyTransition(transition.statement);
  const digest=createHash("sha256").update(payload,"utf8").digest("hex");
  const witnessResult=verifyPolicyWitnessAttestation(store,witnesses,
    {participantId:result.participantId,subjectType:"policy_transition",subjectSha256:digest},now);
  if(!witnessResult.valid)throw new Error("policy transition witness verification failed: "+witnessResult.reason);
  return store.activateRecoveryPolicyTransition(result.participantId,result.fromVersion,result.toVersion,digest,
    transition.statement.effective_at,now.toISOString());
}
