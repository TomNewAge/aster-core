import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { pathToFileURL } from "node:url";
import { sendDistributedTrustMessage } from "./peer-transport.js";
import { PeerReplayStore, createPeerTransportServer } from "./peer-transport.js";

test("peer nonce and message replay state survives reopening SQLite",()=>{
 const dir=mkdtempSync(join(tmpdir(),"aster-peer-")),file=join(dir,"replay.sqlite");
 try{
  const first=new PeerReplayStore(file);
  assert.equal(first.claimNonce("peer:A","nonce-1234567890123456","2026-12-29T00:00:00.000Z"),true);
  first.saveMessage("peer:A","msg-1","a".repeat(64),JSON.stringify({result:{accepted:true}}),"2026-12-29T00:00:00.000Z");
  first.close();
  const second=new PeerReplayStore(file);
  assert.equal(second.claimNonce("peer:A","nonce-1234567890123456","2026-12-29T00:01:00.000Z"),false);
  assert.equal(second.getMessage("peer:A","msg-1")?.bodySha256,"a".repeat(64));
  second.close();
 }finally{rmSync(dir,{recursive:true,force:true});}
});

test("peer HTTP endpoint rejects unsigned and malformed requests before processing",async()=>{
 const replay=new PeerReplayStore(),key=generateKeyPairSync("ed25519");
 const server=createPeerTransportServer({localParticipantId:"peer:B",store:{getPolicyWitnessSet:()=>null,getTrustedMerkleHead:()=>null,recordMerkleHeadEvent:()=>{},acceptTrustedMerkleHead:()=>{throw new Error("not expected");}} as never,replayStore:replay,
  verifyPeerSignature:(id,k,p,s)=>({valid:id==="peer:A"&&k==="key-A"&&verify(null,Buffer.from(p),key.publicKey,Buffer.from(s,"base64url"))}),
  responseKeyId:"key-B",responsePrivateKey:key.privateKey});
 await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
 const address=server.address();assert.ok(address&&typeof address!=="string");
 try{
  const response=await fetch("http://127.0.0.1:"+address.port+"/peer/v1/trust-messages",{method:"POST",body:"{}",headers:{"content-type":"application/json"}});
  assert.equal(response.status,401);
  const malformed=await fetch("http://127.0.0.1:"+address.port+"/peer/v1/trust-messages",{method:"POST",body:"not-json",
   headers:{"x-aster-sender":"peer:A","x-aster-key-id":"key-A","x-aster-timestamp":new Date().toISOString(),
    "x-aster-nonce":"nonce-1234567890123456","x-aster-signature":"invalid"}});
  assert.equal(malformed.status,401);
 }finally{await new Promise<void>((resolve,reject)=>server.close(e=>e?reject(e):resolve()));replay.close();}
});

test("two independent Node processes mutually authenticate a trust-message exchange",async()=>{
 const sender=generateKeyPairSync("ed25519"),receiver=generateKeyPairSync("ed25519");
 const moduleUrl=pathToFileURL(join(process.cwd(),"dist","peer-transport.js")).href;
 const script=`
  import { createPeerTransportServer, PeerReplayStore } from ${JSON.stringify(moduleUrl)};
  import { verify } from "node:crypto";
  const peerPublic=process.env.PEER_PUBLIC;
  const responsePrivate=process.env.RESPONSE_PRIVATE;
  const replay=new PeerReplayStore(process.env.REPLAY_DB);
  const store={getPolicyWitnessSet:()=>null,getTrustedMerkleHead:()=>null,
   recordMerkleHeadEvent:()=>{},acceptTrustedMerkleHead:()=>{throw new Error("not expected")}};
  const server=createPeerTransportServer({localParticipantId:"peer:B",store,replayStore:replay,
   verifyPeerSignature:(id,key,payload,signature)=>({valid:id==="peer:A"&&key==="key-A"&&
    verify(null,Buffer.from(payload),peerPublic,Buffer.from(signature,"base64url"))}),
   responseKeyId:"key-B",responsePrivateKey:responsePrivate});
  server.listen(0,"127.0.0.1",()=>process.stdout.write("ASTER_PORT="+String(server.address().port)+"\\n"));
  process.on("SIGTERM",()=>{server.close(()=>{replay.close();process.exit(0)});server.closeAllConnections();});
 `;
 const dir=mkdtempSync(join(tmpdir(),"aster-peer-process-")),db=join(dir,"receiver.sqlite");
 const child=spawn(process.execPath,["--input-type=module","-e",script],{env:{...process.env,
  PEER_PUBLIC:sender.publicKey.export({type:"spki",format:"pem"}).toString(),
  RESPONSE_PRIVATE:receiver.privateKey.export({type:"pkcs8",format:"pem"}).toString(),REPLAY_DB:db},
  stdio:["ignore","pipe","pipe"]});
 let output="",errors="";child.stdout.setEncoding("utf8");child.stderr.setEncoding("utf8");
 child.stdout.on("data",v=>output+=v);child.stderr.on("data",v=>errors+=v);
 try{
  const started=await new Promise<number>((resolve,reject)=>{
   const deadline=setTimeout(()=>reject(new Error("child server startup timeout: "+errors)),5000);
   child.stdout.on("data",()=>{const match=output.match(/ASTER_PORT=(\d+)/);if(match){clearTimeout(deadline);resolve(Number(match[1]));}});
   child.once("exit",code=>{clearTimeout(deadline);reject(new Error("peer child exited "+code+": "+errors));});
  });
  const result=await sendDistributedTrustMessage("http://127.0.0.1:"+started+"/peer/v1/trust-messages",{
   schema:"aster-fep-trust-sync",version:"0.1-alpha",message_id:"process-message-1",
   sender_participant_id:"peer:A",recipient_participant_id:"peer:B",sent_at:new Date().toISOString(),
   checkpoint:{statement:{participant_id:"peer:A"}} as never,consistency_proof:null
  },{participantId:"peer:A",keyId:"key-A",privateKey:sender.privateKey,expectedPeerId:"peer:B",
   verifyPeerResponse:(id,key,payload,signature)=>id==="peer:B"&&key==="key-B"&&
    verify(null,Buffer.from(payload),receiver.publicKey,Buffer.from(signature,"base64url"))});
  assert.equal(result.authenticatedPeer,"peer:B");
  assert.equal(result.result.accepted,false);
  assert.equal(result.result.reason,"invalid_checkpoint");
 }finally{
  child.kill("SIGTERM");
  const exited=await Promise.race([once(child,"exit").then(()=>true),new Promise<boolean>(resolve=>setTimeout(()=>resolve(false),2000))]);
  if(!exited){child.kill("SIGKILL");await once(child,"exit");}
  rmSync(dir,{recursive:true,force:true});
 }
});


test("SQLite replay claims remain unique across concurrent connections and survive restart",{timeout:10_000},()=>{
 const dir=mkdtempSync(join(tmpdir(),"aster-peer-concurrency-")),file=join(dir,"replay.sqlite");
 try{
  const left=new PeerReplayStore(file),right=new PeerReplayStore(file);
  const claims=Array.from({length:64},(_,i)=>
   (i%2===0?left:right).claimNonce("peer:A",i===63?"shared-nonce":"nonce-"+i,"2026-12-29T00:00:00.000Z"));
  assert.equal(claims.filter(Boolean).length,64);
  assert.equal(left.claimNonce("peer:A","shared-nonce","2026-12-29T00:00:01.000Z"),false);
  assert.equal(right.claimNonce("peer:A","shared-nonce","2026-12-29T00:00:02.000Z"),false);
  left.close();right.close();
  const recovered=new PeerReplayStore(file);
  assert.equal(recovered.claimNonce("peer:A","shared-nonce","2026-12-29T00:01:00.000Z"),false);
  assert.equal(recovered.claimNonce("peer:A","nonce-0","2026-12-29T00:01:00.000Z"),false);
  recovered.close();
 }finally{rmSync(dir,{recursive:true,force:true});}
});

test("peer endpoint handles concurrent duplicate delivery idempotently and rejects nonce replay",{timeout:10_000},async()=>{
 const dir=mkdtempSync(join(tmpdir(),"aster-peer-load-")),file=join(dir,"replay.sqlite");
 const sender=generateKeyPairSync("ed25519"),receiver=generateKeyPairSync("ed25519"),replay=new PeerReplayStore(file);
 const server=createPeerTransportServer({localParticipantId:"peer:B",store:{getPolicyWitnessSet:()=>null,getTrustedMerkleHead:()=>null,recordMerkleHeadEvent:()=>{},acceptTrustedMerkleHead:()=>{throw new Error("not expected");}} as never,replayStore:replay,
  verifyPeerSignature:(id,k,p,s)=>({valid:id==="peer:A"&&k==="key-A"&&verify(null,Buffer.from(p),sender.publicKey,Buffer.from(s,"base64url"))}),
  responseKeyId:"key-B",responsePrivateKey:receiver.privateKey});
 await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
 const address=server.address();assert.ok(address&&typeof address!=="string");
 const url="http://127.0.0.1:"+address.port+"/peer/v1/trust-messages";
 const body=JSON.stringify({schema:"aster-fep-trust-sync",version:"0.1-alpha",message_id:"load-message-1",
  sender_participant_id:"peer:A",recipient_participant_id:"peer:B",sent_at:new Date().toISOString(),
  checkpoint:{statement:{participant_id:"peer:A"}},consistency_proof:null});
 const request=(nonce:string)=>{
  const timestamp=new Date().toISOString();
  const payload=["POST","/peer/v1/trust-messages",timestamp,nonce,createHash("sha256").update(body).digest("hex")].join("\n");
  return fetch(url,{method:"POST",body,signal:AbortSignal.timeout(3000),headers:{"content-type":"application/json",
   "x-aster-sender":"peer:A","x-aster-key-id":"key-A","x-aster-timestamp":timestamp,
   "x-aster-nonce":nonce,"x-aster-signature":sign(null,Buffer.from(payload),sender.privateKey).toString("base64url")}});
 };
 try{
  const responses=await Promise.all(Array.from({length:24},(_,i)=>request("load-nonce-"+String(i).padStart(16,"0"))));
  assert.ok(responses.every(r=>r.status===200));
  const envelopes=await Promise.all(responses.map(r=>r.json() as Promise<{duplicate?:boolean;result:{accepted:boolean;reason?:string}} >));
  assert.equal(envelopes.filter(e=>e.duplicate!==true).length,1);
  assert.equal(envelopes.filter(e=>e.duplicate===true).length,23);
  assert.ok(envelopes.every(e=>e.result.accepted===false&&e.result.reason==="invalid_checkpoint"));
  const reused=await request("load-nonce-0000000000000000");
  assert.equal(reused.status,409);
  assert.equal((await reused.json() as {error:string}).error,"replayed_nonce");
 }finally{
  server.closeAllConnections();
  await new Promise<void>((resolve,reject)=>server.close(e=>e?reject(e):resolve()));
  replay.close();rmSync(dir,{recursive:true,force:true});
 }
});

test("peer client reports interrupted network connections without accepting a response",async()=>{
 const key=generateKeyPairSync("ed25519");
 const server=createServer((_req,res)=>res.destroy());
 await new Promise<void>(resolve=>server.listen(0,"127.0.0.1",resolve));
 const address=server.address();assert.ok(address&&typeof address!=="string");
 try{
  await assert.rejects(sendDistributedTrustMessage("http://127.0.0.1:"+address.port+"/peer/v1/trust-messages",{
   schema:"aster-fep-trust-sync",version:"0.1-alpha",message_id:"interrupted-message",
   sender_participant_id:"peer:A",recipient_participant_id:"peer:B",sent_at:new Date().toISOString(),
   checkpoint:{statement:{participant_id:"peer:A"}} as never,consistency_proof:null
  },{participantId:"peer:A",keyId:"key-A",privateKey:key.privateKey,expectedPeerId:"peer:B",
   verifyPeerResponse:()=>true}));
 }finally{server.closeAllConnections();await new Promise<void>((resolve,reject)=>server.close(e=>e?reject(e):resolve()));}
});
