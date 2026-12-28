import { policySubjectDigest, verifyPolicyWitnessAttestation, type SignedPolicyWitnessAttestation } from "./policy-witness.js";
import { applyRecoveryPolicyBootstrap, type SignedRecoveryPolicyBootstrap } from "./policy-bootstrap.js";
import { applyRecoveryPolicyTransition, type SignedRecoveryPolicyTransition } from "./policy-governance.js";
import { serializeRecoveryPolicyBootstrap } from "./policy-bootstrap.js";
import { serializeRecoveryPolicyTransition } from "./policy-governance.js";

type WitnessStore={
  getPolicyWitnessSet(participantId:string,version:string):{threshold:number;witnesses:Array<{witness_id:string;public_key_pem:string}>}|null;
};
export function applyWitnessedRecoveryPolicyBootstrap(
  store:Parameters<typeof applyRecoveryPolicyBootstrap>[0]&WitnessStore,
  bootstrap:SignedRecoveryPolicyBootstrap,witnesses:SignedPolicyWitnessAttestation,now=new Date()
){
  const digest=policySubjectDigest(serializeRecoveryPolicyBootstrap(bootstrap.statement));
  const check=verifyPolicyWitnessAttestation(store,witnesses,{participantId:bootstrap.statement.participant_id,subjectType:"policy_bootstrap",subjectSha256:digest},now);
  if(!check.valid)throw new Error("policy bootstrap witness verification failed: "+check.reason);
  return {...applyRecoveryPolicyBootstrap(store,bootstrap,witnesses,now),witnessCount:check.witnessCount};
}
export function applyWitnessedRecoveryPolicyTransition(
  store:Parameters<typeof applyRecoveryPolicyTransition>[0]&WitnessStore,
  transition:SignedRecoveryPolicyTransition,witnesses:SignedPolicyWitnessAttestation,now=new Date()
){
  const digest=policySubjectDigest(serializeRecoveryPolicyTransition(transition.statement));
  const check=verifyPolicyWitnessAttestation(store,witnesses,{participantId:transition.statement.participant_id,subjectType:"policy_transition",subjectSha256:digest},now);
  if(!check.valid)throw new Error("policy transition witness verification failed: "+check.reason);
  return {...applyRecoveryPolicyTransition(store,transition,witnesses,now),witnessCount:check.witnessCount};
}
