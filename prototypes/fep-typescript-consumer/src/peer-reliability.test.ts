import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync,rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { calculatePeerRetryDelay,PeerCircuitBreaker,PeerReliability,PeerReliabilityStore } from "./peer-reliability.js";

test("exponential retry delay is capped and jittered deterministically",()=>{
 assert.equal(calculatePeerRetryDelay(1,{baseDelayMs:100,maxDelayMs:1000,jitterRatio:0.2},()=>0),80);
 assert.equal(calculatePeerRetryDelay(2,{baseDelayMs:100,maxDelayMs:1000,jitterRatio:0.2},()=>0.5),200);
 assert.equal(calculatePeerRetryDelay(8,{baseDelayMs:100,maxDelayMs:500,jitterRatio:0.2},()=>1),500);
 assert.throws(()=>calculatePeerRetryDelay(0),/invalid peer retry policy/);
});

test("circuit breaker opens per peer and permits one half-open probe",()=>{
 const breaker=new PeerCircuitBreaker(2,100);
 assert.equal(breaker.tryAcquire("peer:A",0),true);
 breaker.recordFailure("peer:A",0);breaker.recordFailure("peer:A",1);
 assert.equal(breaker.snapshot("peer:A").state,"open");
 assert.equal(breaker.tryAcquire("peer:A",50),false);
 assert.equal(breaker.tryAcquire("peer:A",101),true);
 assert.equal(breaker.snapshot("peer:A").state,"half_open");
 assert.equal(breaker.tryAcquire("peer:A",102),false);
 breaker.recordSuccess("peer:A");
 assert.deepEqual(breaker.snapshot("peer:A"),{state:"closed",failures:0,openedUntil:null});
 assert.equal(breaker.tryAcquire("peer:B",102),true);
});

test("persistent outbox survives restart, retries failures, and records peer metrics",async()=>{
 const dir=mkdtempSync(join(tmpdir(),"aster-peer-outbox-")),file=join(dir,"outbox.sqlite");
 let now=1_000;
 try{
  let store=new PeerReliabilityStore(file);
  const reliability=new PeerReliability(store,{now:()=>now,random:()=>0.5,maxAttempts:4,
   baseDelayMs:100,maxDelayMs:1000,jitterRatio:0,circuitFailureThreshold:5});
  const first=reliability.enqueue("peer:A","message-1",{body:"one"});
  assert.equal(first.state,"pending");
  assert.equal(reliability.enqueue("peer:A","message-1",{body:"one"}).messageId,"message-1");
  assert.throws(()=>reliability.enqueue("peer:A","message-1",{body:"different"}),/different payload/);
  const failed=await reliability.processOne("worker-1",async()=>{throw new Error("temporary network outage");});
  assert.equal(failed.status,"retry_scheduled");
  assert.equal(reliability.metrics("peer:A").pending,1);
  assert.equal(reliability.metrics("peer:A").attempts,1);
  assert.equal(reliability.metrics("peer:A").lastFailureAt,now);
  store.close();

  store=new PeerReliabilityStore(file);
  const resumed=new PeerReliability(store,{now:()=>now,random:()=>0.5,maxAttempts:4,
   baseDelayMs:100,maxDelayMs:1000,jitterRatio:0,circuitFailureThreshold:5});
  assert.equal(resumed.store.get("peer:A","message-1")?.state,"pending");
  assert.equal((await resumed.processOne("worker-2",async()=>{})).status,"idle");
  now+=100;
  assert.equal((await resumed.processOne("worker-2",async(peer,payload,id)=>{
   assert.equal(peer,"peer:A");assert.equal(payload,'{"body":"one"}');assert.equal(id,"message-1");
  })).status,"delivered");
  const metrics=resumed.metrics("peer:A");
  assert.equal(metrics.delivered,1);assert.equal(metrics.pending,0);assert.equal(metrics.attempts,2);
  store.close();
 }finally{rmSync(dir,{recursive:true,force:true});}
});

test("expired in-flight lease is recovered and re-delivered after worker crash",async()=>{
 const dir=mkdtempSync(join(tmpdir(),"aster-peer-crash-")),file=join(dir,"outbox.sqlite");
 let now=10_000;
 try{
  let store=new PeerReliabilityStore(file);
  const first=new PeerReliability(store,{now:()=>now,leaseMs:50,maxAttempts:3});
  first.enqueue("peer:B","crash-message",{checkpoint:7});
  const claim=store.claimDue("crashed-worker",now,50,3,1)[0];
  assert.equal(claim.state,"in_flight");assert.equal(claim.attempts,1);
  store.close();

  store=new PeerReliabilityStore(file);
  const recovered=new PeerReliability(store,{now:()=>now,leaseMs:50,maxAttempts:3});
  assert.equal(recovered.recoverExpiredLeases(),0);
  now+=51;
  assert.equal(recovered.recoverExpiredLeases(),1);
  assert.equal(store.get("peer:B","crash-message")?.state,"pending");
  assert.equal((await recovered.processOne("replacement-worker",async()=>{})).status,"delivered");
  assert.equal(recovered.metrics("peer:B").attempts,2);
  store.close();
 }finally{rmSync(dir,{recursive:true,force:true});}
});

test("open circuit defers queued work until a successful half-open probe",async()=>{
 let now=5_000;
 const store=new PeerReliabilityStore();
 const reliability=new PeerReliability(store,{now:()=>now,random:()=>0.5,maxAttempts:5,baseDelayMs:1,maxDelayMs:10,
  jitterRatio:0,circuitFailureThreshold:1,circuitResetMs:100});
 reliability.enqueue("peer:C","failure",{});
 reliability.enqueue("peer:C","held",{});
 assert.equal((await reliability.processOne("worker",async()=>{throw new Error("offline");})).status,"retry_scheduled");
 assert.equal(reliability.metrics("peer:C").circuitState,"open");
 const blocked=await reliability.processOne("worker",async()=>{assert.fail("open circuit must not send");});
 assert.equal(blocked.status,"circuit_open");
 assert.equal(reliability.metrics("peer:C").pending,2);
 now+=100;
 assert.equal((await reliability.processOne("worker",async()=>{})).status,"delivered");
 assert.equal(reliability.metrics("peer:C").circuitState,"closed");
 assert.equal((await reliability.processOne("worker",async()=>{})).status,"delivered");
 assert.equal(reliability.metrics("peer:C").delivered,2);
 store.close();
});


test("outbox state never commits without its matching audit event",async()=>{
 let now=20_000;
 const store=new PeerReliabilityStore();
 const reliability=new PeerReliability(store,{now:()=>now,leaseMs:100,maxAttempts:3});
 reliability.enqueue("peer:atomic","message-atomic",{payload:true});
 store.db.exec(`CREATE TRIGGER reject_delivery_audit BEFORE INSERT ON fep_peer_audit
  WHEN NEW.event IN ('delivery_succeeded','retry_scheduled')
  BEGIN SELECT RAISE(ABORT,'audit_blocked'); END;`);
 await assert.rejects(()=>reliability.processOne("worker",async()=>{}));
 const item=store.get("peer:atomic","message-atomic");
 assert.equal(item?.state,"in_flight");
 assert.equal(store.audit("peer:atomic").some(x=>x.event==="delivery_succeeded"||x.event==="retry_scheduled"),false);
 now+=101;
 assert.equal(reliability.recoverExpiredLeases(),1);
 assert.equal(store.get("peer:atomic","message-atomic")?.state,"pending");
 store.close();
});

test("non-retryable delivery failures move directly to the dead-letter state",async()=>{
 const store=new PeerReliabilityStore(),reliability=new PeerReliability(store,{now:()=>1_000,maxAttempts:9});
 reliability.enqueue("peer:D","permanent",{});
 const result=await reliability.processOne("worker",async()=>{throw Object.assign(new Error("invalid peer key"),{retryable:false});});
 assert.equal(result.status,"dead");
 assert.equal(reliability.metrics("peer:D").dead,1);
 assert.equal(reliability.metrics("peer:D").pending,0);
 assert.equal(reliability.metrics("peer:D").circuitState,"closed");
 store.close();
});
