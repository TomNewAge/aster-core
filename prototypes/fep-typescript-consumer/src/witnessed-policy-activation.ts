import { digestPolicyOperation, verifyPolicyWitnessAttestation, type SignedPolicyWitnessAttestation } from "./policy-witnesses.js";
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
  const digest=digestPolicyOperation(serializeRecoveryPolicyBootstrap(bootstrap.statement));
  const check=verifyPolicyWitnessAttestation(store,witnesses,"bootstrap",digest,now);
  if(!check.valid)throw new Error("policy bootstrap witness verification failed: "+check.reason);
  return {...applyRecoveryPolicyBootstrap(store,bootstrap,witnesses,now),witnessCount:check.witnessCount};
}
export function applyWitnessedRecoveryPolicyTransition(
  store:Parameters<typeof applyRecoveryPolicyTransition>[0]&WitnessStore,
  transition:SignedRecoveryPolicyTransition,witnesses:SignedPolicyWitnessAttestation,now=new Date()
){
  const digest=digestPolicyOperation(serializeRecoveryPolicyTransition(transition.statement));
  const check=verifyPolicyWitnessAttestation(store,witnesses,"transition",digest,now);
  if(!check.valid)throw new Error("policy transition witness verification failed: "+check.reason);
  return {...applyRecoveryPolicyTransition(store,transition,witnesses,now),witnessCount:check.witnessCount};
}
