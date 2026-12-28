import type { SignedMerkleCheckpoint } from "./merkle-checkpoint.js";
import type { MerkleConsistencyProof } from "./merkle-transparency.js";
import { observeTrustedMerkleCheckpoint, type TrustedHeadResult, type TrustedMerkleHeadStore } from "./trusted-merkle-head.js";

export interface DistributedTrustMessage {
  schema:"aster-fep-trust-sync"; version:"0.1-alpha"; message_id:string;
  sender_participant_id:string; recipient_participant_id:string;
  sent_at:string; checkpoint:SignedMerkleCheckpoint;
  consistency_proof:MerkleConsistencyProof|null;
}
export interface DistributedTrustStore extends TrustedMerkleHeadStore {
  getPolicyWitnessSet(participantId:string,version:string):{
    threshold:number;witnesses:Array<{witness_id:string;public_key_pem:string}>
  }|null;
}
export type DistributedTrustResult =
 | {accepted:true;messageId:string;senderParticipantId:string;head:TrustedHeadResult extends {accepted:true;head:infer H}?H:never;status:"accepted_genesis"|"accepted_extension"|"duplicate"}
 | {accepted:false;messageId:string|null;reason:"invalid_message"|"wrong_recipient"|"sender_mismatch"|"invalid_checkpoint"|"witness_verification_failed"|"rollback_detected"|"fork_detected"|"invalid_consistency_proof"|"concurrent_update"};

const ISO=(v:unknown):v is string=>typeof v==="string"&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString()===v;
export function createDistributedTrustMessage(input:{
  messageId:string;senderParticipantId:string;recipientParticipantId:string;sentAt:string;
  checkpoint:SignedMerkleCheckpoint;consistencyProof:MerkleConsistencyProof|null;
}):DistributedTrustMessage {
  if(!input.messageId.trim()||!input.senderParticipantId.trim()||!input.recipientParticipantId.trim()||
    !ISO(input.sentAt)||input.checkpoint.statement.participant_id!==input.senderParticipantId)
    throw new TypeError("invalid distributed trust message fields");
  return {schema:"aster-fep-trust-sync",version:"0.1-alpha",message_id:input.messageId,
    sender_participant_id:input.senderParticipantId,recipient_participant_id:input.recipientParticipantId,
    sent_at:input.sentAt,checkpoint:input.checkpoint,consistency_proof:input.consistencyProof};
}
export function receiveDistributedTrustMessage(store:DistributedTrustStore,message:DistributedTrustMessage,
  recipientParticipantId:string,now=new Date()):DistributedTrustResult {
  const fail=(reason:DistributedTrustResult extends infer _ ? "invalid_message"|"wrong_recipient"|"sender_mismatch"|"invalid_checkpoint"|"witness_verification_failed"|"rollback_detected"|"fork_detected"|"invalid_consistency_proof"|"concurrent_update":never):DistributedTrustResult=>
    ({accepted:false,messageId:typeof message?.message_id==="string"?message.message_id:null,reason});
  if(!message||typeof message!=="object"||message.schema!=="aster-fep-trust-sync"||message.version!=="0.1-alpha"||
    typeof message.message_id!=="string"||!message.message_id.trim()||!ISO(message.sent_at)||
    typeof message.sender_participant_id!=="string"||typeof message.recipient_participant_id!=="string"||
    !message.checkpoint||!Object.hasOwn(message,"consistency_proof"))return fail("invalid_message");
  if(message.recipient_participant_id!==recipientParticipantId)return fail("wrong_recipient");
  if(message.checkpoint.statement?.participant_id!==message.sender_participant_id)return fail("sender_mismatch");
  const result=observeTrustedMerkleCheckpoint(store,message.checkpoint,message.consistency_proof,now);
  if(!result.accepted)return fail(result.reason);
  return {accepted:true,messageId:message.message_id,senderParticipantId:message.sender_participant_id,
    head:result.head,status:result.status};
}
