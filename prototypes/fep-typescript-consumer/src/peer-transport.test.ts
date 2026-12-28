import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateKeyPairSync, sign, verify } from "node:crypto";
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
 const server=createPeerTransportServer({localParticipantId:"peer:B",store:{} as never,replayStore:replay,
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
