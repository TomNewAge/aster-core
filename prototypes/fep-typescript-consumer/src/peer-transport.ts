import { createHash, sign, type KeyLike } from "node:crypto";
import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { request as httpsRequest } from "node:https";
import { DatabaseSync } from "node:sqlite";
import type { DistributedTrustMessage, DistributedTrustStore, DistributedTrustResult } from "./distributed-trust-sync.js";
import { receiveDistributedTrustMessage } from "./distributed-trust-sync.js";

const sha=(value:string)=>createHash("sha256").update(value,"utf8").digest("hex");
const b64=(value:Buffer)=>value.toString("base64url");
const canonical=(method:string,path:string,timestamp:string,nonce:string,body:string)=>
  [method.toUpperCase(),path,timestamp,nonce,sha(body)].join("\n");

export class PeerReplayStore {
  readonly db:DatabaseSync;
  constructor(database:DatabaseSync|string=":memory:"){
    this.db=typeof database==="string"?new DatabaseSync(database):database;
    this.db.exec("PRAGMA busy_timeout=5000;");
    if(typeof database==="string"&&database!==":memory:")this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
    this.db.exec(`CREATE TABLE IF NOT EXISTS fep_peer_nonces(
      sender_id TEXT NOT NULL, nonce TEXT NOT NULL, seen_at TEXT NOT NULL,
      PRIMARY KEY(sender_id,nonce));
      CREATE TABLE IF NOT EXISTS fep_peer_messages(
      sender_id TEXT NOT NULL, message_id TEXT NOT NULL, body_sha256 TEXT NOT NULL,
      received_at TEXT NOT NULL, response_json TEXT NOT NULL,
      PRIMARY KEY(sender_id,message_id));`);
  }
  claimNonce(senderId:string,nonce:string,at:string):boolean{
    const result=this.db.prepare("INSERT INTO fep_peer_nonces(sender_id,nonce,seen_at) VALUES(?,?,?) ON CONFLICT(sender_id,nonce) DO NOTHING").run(senderId,nonce,at);
    return Number(result.changes)===1;
  }
  getMessage(senderId:string,messageId:string):{bodySha256:string;responseJson:string}|null{
    const r=this.db.prepare("SELECT body_sha256,response_json FROM fep_peer_messages WHERE sender_id=? AND message_id=?")
      .get(senderId,messageId) as {body_sha256:string;response_json:string}|undefined;
    return r?{bodySha256:String(r.body_sha256),responseJson:String(r.response_json)}:null;
  }
  saveMessage(senderId:string,messageId:string,bodySha256:string,responseJson:string,at:string):void{
    this.db.prepare("INSERT INTO fep_peer_messages(sender_id,message_id,body_sha256,received_at,response_json) VALUES(?,?,?,?,?)")
      .run(senderId,messageId,bodySha256,at,responseJson);
  }
  close():void{this.db.close();}
}

export interface PeerTransportOptions {
  localParticipantId:string;
  store:DistributedTrustStore;
  replayStore:PeerReplayStore;
  verifyPeerSignature:(participantId:string,keyId:string,payload:string,signature:string,signedAt:string)=>{valid:boolean};
  responseKeyId:string;
  responsePrivateKey:KeyLike|string;
  maxClockSkewMs?:number;
  maxBodyBytes?:number;
  now?:()=>Date;
}
function json(res:ServerResponse,status:number,value:unknown):void{
  res.writeHead(status,{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"});
  res.end(JSON.stringify(value));
}
async function readBody(req:IncomingMessage,max:number):Promise<string>{
  let body="",size=0;
  for await(const chunk of req){const part=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);size+=part.length;if(size>max)throw new RangeError("body_too_large");body+=part.toString("utf8");}
  return body;
}
function signResponse(status:number,body:string,participantId:string,keyId:string,key:KeyLike|string,timestamp:string,nonce:string){
  const payload=canonical("RESPONSE",String(status),timestamp,nonce,body);
  return {participant_id:participantId,key_id:keyId,timestamp,nonce,signature:b64(sign(null,Buffer.from(payload),key))};
}
export function createPeerTransportServer(options:PeerTransportOptions):Server{
  const skew=options.maxClockSkewMs??120_000,max=options.maxBodyBytes??1_048_576,now=options.now??(()=>new Date());
  return createServer(async(req,res)=>{
    const path=new URL(req.url??"/","http://localhost").pathname;
    if(req.method!=="POST"||path!=="/peer/v1/trust-messages"){json(res,req.method==="POST"?404:405,{error:req.method==="POST"?"not_found":"method_not_allowed"});return;}
    let body:string;
    try{body=await readBody(req,max);}catch{json(res,413,{error:"body_too_large"});return;}
    const sender=req.headers["x-aster-sender"],keyId=req.headers["x-aster-key-id"],timestamp=req.headers["x-aster-timestamp"],nonce=req.headers["x-aster-nonce"],signature=req.headers["x-aster-signature"];
    if([sender,keyId,timestamp,nonce,signature].some(v=>typeof v!=="string"||!v)||typeof sender!=="string"||typeof keyId!=="string"||typeof timestamp!=="string"||typeof nonce!=="string"||typeof signature!=="string"){
      json(res,401,{error:"authentication_required"});return;
    }
    const signedAt=Date.parse(timestamp),current=now();
    if(!Number.isFinite(signedAt)||Math.abs(current.getTime()-signedAt)>skew||!/^[A-Za-z0-9_-]{16,128}$/.test(nonce)){
      json(res,401,{error:"stale_or_invalid_authentication"});return;
    }
    const payload=canonical("POST",path,timestamp,nonce,body);
    if(!options.verifyPeerSignature(sender,keyId,payload,signature,timestamp).valid){json(res,401,{error:"invalid_peer_signature"});return;}
    const digest=sha(body);
    let message:DistributedTrustMessage;
    try{message=JSON.parse(body) as DistributedTrustMessage;}catch{json(res,400,{error:"invalid_json"});return;}
    if(message.sender_participant_id!==sender||message.recipient_participant_id!==options.localParticipantId){
      json(res,403,{error:"participant_binding_mismatch"});return;
    }
    if(!options.replayStore.claimNonce(sender,nonce,current.toISOString())){json(res,409,{error:"replayed_nonce"});return;}
    const previous=options.replayStore.getMessage(sender,message.message_id);
    if(previous){
      if(previous.bodySha256!==digest){json(res,409,{error:"message_id_conflict"});return;}
      const parsed=JSON.parse(previous.responseJson) as {result:DistributedTrustResult};
      const responseBody=JSON.stringify({result:parsed.result,duplicate:true});
      const responseTimestamp=current.toISOString();
      const auth=signResponse(200,responseBody,options.localParticipantId,options.responseKeyId,options.responsePrivateKey,responseTimestamp,nonce);
      json(res,200,{result:parsed.result,duplicate:true,auth});return;
    }
    const result=receiveDistributedTrustMessage(options.store,message,options.localParticipantId,current);
    const responseBody=JSON.stringify({result});
    const responseTimestamp=current.toISOString(),responseNonce=nonce;
    const auth=signResponse(200,responseBody,options.localParticipantId,options.responseKeyId,options.responsePrivateKey,responseTimestamp,responseNonce);
    const envelope={result,auth};
    options.replayStore.saveMessage(sender,message.message_id,digest,JSON.stringify(envelope),current.toISOString());
    json(res,200,envelope);
  });
}

export interface PeerTransportClientOptions {
  participantId:string; keyId:string; privateKey:KeyLike|string;
  expectedPeerId:string; verifyPeerResponse:(participantId:string,keyId:string,payload:string,signature:string,signedAt:string)=>boolean;
  timeoutMs?:number;
}
export async function sendDistributedTrustMessage(url:string,message:DistributedTrustMessage,options:PeerTransportClientOptions):Promise<{result:DistributedTrustResult;authenticatedPeer:string}>{
  const target=new URL(url);
  if(target.protocol!=="http:"&&target.protocol!=="https:")throw new TypeError("peer URL must use HTTP or HTTPS");
  const path=target.pathname||"/",body=JSON.stringify(message),timestamp=new Date().toISOString();
  const nonce=b64((await import("node:crypto")).randomBytes(24));
  const signature=b64(sign(null,Buffer.from(canonical("POST",path,timestamp,nonce,body)),options.privateKey));
  const response=await new Promise<{status:number;body:string}>( (resolve,reject)=>{
    const requestFn=target.protocol==="https:"?httpsRequest:httpRequest;
    const req=requestFn(target,{method:"POST",headers:{"content-type":"application/json","content-length":Buffer.byteLength(body),
      "x-aster-sender":options.participantId,"x-aster-key-id":options.keyId,"x-aster-timestamp":timestamp,"x-aster-nonce":nonce,"x-aster-signature":signature},
      timeout:options.timeoutMs??10_000},r=>{let data="";r.setEncoding("utf8");r.on("data",chunk=>data+=chunk);r.on("end",()=>resolve({status:r.statusCode??0,body:data}));});
    req.on("timeout",()=>req.destroy(new Error("peer_timeout")));req.on("error",reject);req.end(body);
  });
  let envelope:any;try{envelope=JSON.parse(response.body);}catch{throw new Error("peer_returned_invalid_json");}
  if(response.status!==200||!envelope.auth||!envelope.result)throw new Error("peer_transport_error:"+response.status+":"+String(envelope.error??"invalid_response"));
  const auth=envelope.auth as {participant_id:string;key_id:string;timestamp:string;nonce:string;signature:string};
  const responseBody=JSON.stringify(envelope.duplicate?{result:envelope.result,duplicate:true}:{result:envelope.result});
  const responsePayload=canonical("RESPONSE","200",auth.timestamp,auth.nonce,responseBody);
  if(auth.participant_id!==options.expectedPeerId||auth.nonce!==nonce||
    !options.verifyPeerResponse(auth.participant_id,auth.key_id,responsePayload,auth.signature,auth.timestamp))
    throw new Error("peer_response_authentication_failed");
  return {result:envelope.result as DistributedTrustResult,authenticatedPeer:auth.participant_id};
}
