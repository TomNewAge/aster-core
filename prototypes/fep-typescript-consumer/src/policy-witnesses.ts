import { createHash, createPrivateKey, createPublicKey, sign, verify, type KeyLike } from "node:crypto";

export interface PolicyWitnessStatement {
  schema:"aster-fep-policy-witness-attestation";
  version:"0.1-alpha";
  participant_id:string;
  operation:"bootstrap"|"transition";
  operation_sha256:string;
  witness_set_version:string;
  issued_at:string;
  expires_at:string;
}
export interface SignedPolicyWitnessAttestation {
  statement:PolicyWitnessStatement;
  signatures:Array<{witness_id:string;signature:string}>;
}
const fields=["schema","version","participant_id","operation","operation_sha256","witness_set_version","issued_at","expires_at"];
function canonicalTime(value:string):boolean{return typeof value==="string"&&Number.isFinite(Date.parse(value))&&new Date(value).toISOString()===value;}
export function serializePolicyWitnessStatement(s:PolicyWitnessStatement):string {
  if(!s||typeof s!=="object"||Object.keys(s).length!==fields.length||fields.some(k=>!Object.hasOwn(s,k))||
    s.schema!=="aster-fep-policy-witness-attestation"||s.version!=="0.1-alpha"||
    typeof s.participant_id!=="string"||!s.participant_id.trim()||
    (s.operation!=="bootstrap"&&s.operation!=="transition")||
    typeof s.operation_sha256!=="string"||!/^[a-f0-9]{64}$/.test(s.operation_sha256)||
    typeof s.witness_set_version!=="string"||!/^[A-Za-z0-9._:-]{1,128}$/.test(s.witness_set_version)||
    !canonicalTime(s.issued_at)||!canonicalTime(s.expires_at)||Date.parse(s.expires_at)<=Date.parse(s.issued_at))
    throw new TypeError("invalid policy witness statement");
  return JSON.stringify({schema:s.schema,version:s.version,participant_id:s.participant_id,operation:s.operation,
    operation_sha256:s.operation_sha256,witness_set_version:s.witness_set_version,issued_at:s.issued_at,expires_at:s.expires_at});
}
export function digestPolicyOperation(payload:string):string {
  if(typeof payload!=="string"||!payload)throw new TypeError("operation payload must be a non-empty string");
  return createHash("sha256").update(payload,"utf8").digest("hex");
}
export function signPolicyWitnessAttestation(statement:PolicyWitnessStatement,
  signatures:Array<{witness_id:string;private_key:KeyLike|string}>):SignedPolicyWitnessAttestation {
  const payload=Buffer.from(serializePolicyWitnessStatement(statement)),seen=new Set<string>();
  return {statement,signatures:signatures.map(item=>{
    if(!/^[A-Za-z0-9._:-]{1,128}$/.test(item.witness_id)||seen.has(item.witness_id))throw new TypeError("duplicate or invalid witness ID");
    seen.add(item.witness_id);
    const key=typeof item.private_key==="string"||Buffer.isBuffer(item.private_key)?createPrivateKey(item.private_key):item.private_key;
    if(key.asymmetricKeyType!=="ed25519")throw new TypeError("witness signatures require Ed25519");
    return {witness_id:item.witness_id,signature:sign(null,payload,key).toString("base64url")};
  })};
}
export function verifyPolicyWitnessAttestation(
  store:{getPolicyWitnessSet(participantId:string,version:string):{threshold:number;witnesses:Array<{witness_id:string;public_key_pem:string}>}|null},
  attestation:SignedPolicyWitnessAttestation,expectedOperation:"bootstrap"|"transition",expectedDigest:string,now=new Date()
):{valid:true;witnessCount:number;threshold:number}|{valid:false;reason:"invalid_statement"|"witness_set_not_found"|"operation_mismatch"|"operation_digest_mismatch"|"not_yet_valid"|"expired"|"insufficient_witnesses"} {
  let payload:string;
  try{payload=serializePolicyWitnessStatement(attestation.statement);if(!(now instanceof Date)||!Number.isFinite(now.getTime())||!Array.isArray(attestation.signatures))return {valid:false,reason:"invalid_statement"};}
  catch{return {valid:false,reason:"invalid_statement"};}
  const s=attestation.statement,set=store.getPolicyWitnessSet(s.participant_id,s.witness_set_version);
  if(!set)return {valid:false,reason:"witness_set_not_found"};
  if(s.operation!==expectedOperation)return {valid:false,reason:"operation_mismatch"};
  if(s.operation_sha256!==expectedDigest)return {valid:false,reason:"operation_digest_mismatch"};
  if(now.getTime()<Date.parse(s.issued_at))return {valid:false,reason:"not_yet_valid"};
  if(now.getTime()>=Date.parse(s.expires_at))return {valid:false,reason:"expired"};
  const keys=new Map(set.witnesses.map(w=>[w.witness_id,w.public_key_pem])),counted=new Set<string>();
  for(const item of attestation.signatures){
    const pem=keys.get(item.witness_id);
    if(!pem||counted.has(item.witness_id)||typeof item.signature!=="string"||!/^[A-Za-z0-9_-]+$/.test(item.signature))continue;
    try{const key=createPublicKey(pem);if(key.asymmetricKeyType==="ed25519"&&verify(null,Buffer.from(payload),key,Buffer.from(item.signature,"base64url")))counted.add(item.witness_id);}catch{/* invalid witness signature */}
  }
  if(counted.size<set.threshold)return {valid:false,reason:"insufficient_witnesses"};
  return {valid:true,witnessCount:counted.size,threshold:set.threshold};
}
