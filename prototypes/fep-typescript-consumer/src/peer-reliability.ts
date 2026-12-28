import { DatabaseSync } from "node:sqlite";
import { randomUUID, createHash } from "node:crypto";

export type PeerCircuitState = "closed" | "open" | "half_open";
export type PeerOutboxState = "pending" | "in_flight" | "delivered" | "dead";

export interface PeerRetryPolicy {
  maxAttempts?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  jitterRatio?: number;
}
export interface PeerReliabilityOptions extends PeerRetryPolicy {
  leaseMs?: number;
  circuitFailureThreshold?: number;
  circuitResetMs?: number;
  now?: () => number;
  random?: () => number;
}
export interface PeerOutboxItem {
  peerId: string; messageId: string; payload: string; state: PeerOutboxState;
  attempts: number; availableAt: number; leaseOwner: string | null;
  leaseUntil: number | null; lastError: string | null;
}
export interface PeerMetrics {
  peerId: string; pending: number; inFlight: number; delivered: number; dead: number;
  attempts: number; lastSuccessAt: number | null; lastFailureAt: number | null;
  circuitState: PeerCircuitState; circuitFailures: number; circuitOpenedUntil: number | null;
}
export interface PeerProcessResult {
  status: "idle" | "delivered" | "retry_scheduled" | "dead" | "circuit_open";
  item?: PeerOutboxItem; retryAt?: number; error?: string;
}

const clamp=(v:number,min:number,max:number)=>Math.min(max,Math.max(min,v));
export function calculatePeerRetryDelay(attempt:number,policy:PeerRetryPolicy={},random=Math.random):number {
  const base=policy.baseDelayMs??1_000,max=policy.maxDelayMs??60_000,jitter=policy.jitterRatio??0.2;
  if(!Number.isInteger(attempt)||attempt<1||!Number.isFinite(base)||base<0||
    !Number.isFinite(max)||max<base||!Number.isFinite(jitter)||jitter<0||jitter>1)
    throw new RangeError("invalid peer retry policy");
  const unit=random();
  if(!Number.isFinite(unit)||unit<0||unit>1)throw new RangeError("random source must return a value between 0 and 1");
  const exponential=Math.min(max,base*2**Math.min(attempt-1,52));
  return Math.round(clamp(exponential*(1-jitter+2*jitter*unit),0,max));
}

export class PeerCircuitBreaker {
  private readonly peers=new Map<string,{state:PeerCircuitState;failures:number;openedUntil:number;probe:boolean}>();
  constructor(private readonly threshold=3,private readonly resetMs=30_000){
    if(!Number.isInteger(threshold)||threshold<1||!Number.isFinite(resetMs)||resetMs<1)
      throw new RangeError("invalid circuit breaker configuration");
  }
  tryAcquire(peerId:string,now=Date.now()):boolean {
    const c=this.peers.get(peerId)??{state:"closed" as const,failures:0,openedUntil:0,probe:false};
    if(c.state==="open"){
      if(now<c.openedUntil)return false;
      c.state="half_open";c.probe=false;
    }
    if(c.state==="half_open"){
      if(c.probe)return false;
      c.probe=true;
    }
    this.peers.set(peerId,c);return true;
  }
  recordSuccess(peerId:string):void {this.peers.set(peerId,{state:"closed",failures:0,openedUntil:0,probe:false});}
  recordFailure(peerId:string,now=Date.now()):void {
    const c=this.peers.get(peerId)??{state:"closed" as const,failures:0,openedUntil:0,probe:false};
    c.failures+=1;c.probe=false;
    if(c.state==="half_open"||c.failures>=this.threshold){c.state="open";c.openedUntil=now+this.resetMs;}
    this.peers.set(peerId,c);
  }
  releaseProbe(peerId:string):void {
    const c=this.peers.get(peerId);if(c?.state==="half_open")c.probe=false;
  }
  snapshot(peerId:string):{state:PeerCircuitState;failures:number;openedUntil:number|null} {
    const c=this.peers.get(peerId);return c?{state:c.state,failures:c.failures,openedUntil:c.state==="open"?c.openedUntil:null}:
      {state:"closed",failures:0,openedUntil:null};
  }
}

export interface PeerReliabilityStoreOptions { expectedAuditHeadHash?: string; }
export interface PeerAuditExportBundle {
  schema:"aster-peer-audit-export-v2"; algorithm:"sha256-chain-v1"; exportedAt:string;
  entries:Array<{sequence:number;id:number;peerId:string;messageId:string|null;event:string;detailJson:string;occurredAt:number;previousHash:string;eventHash:string}>;
  checkpoint:{treeSize:number;headHash:string;exportDigest:string};
}
export function verifyPeerAuditBundle(bundle:PeerAuditExportBundle,expectedHeadHash?:string):{valid:boolean;reason:string;headHash:string} {
  const fail=(reason:string,headHash="0".repeat(64))=>({valid:false,reason,headHash});
  if(!bundle||bundle.schema!=="aster-peer-audit-export-v2"||bundle.algorithm!=="sha256-chain-v1"||!Array.isArray(bundle.entries)||!bundle.checkpoint)return fail("invalid_export_envelope");
  let previous="0".repeat(64),sequence=0;
  for(const entry of bundle.entries){
    sequence++;
    if(entry.sequence!==sequence)return fail("sequence_gap_or_reordering",previous);
    if(entry.previousHash!==previous)return fail("previous_hash_mismatch",previous);
    const canonical=JSON.stringify({schema:"aster-peer-audit-entry-v2",sequence:entry.sequence,id:entry.id,peer_id:entry.peerId,
      message_id:entry.messageId,event:entry.event,detail_json:entry.detailJson,occurred_at:entry.occurredAt,previous_hash:previous});
    const actual=createHash("sha256").update(canonical,"utf8").digest("hex");
    if(entry.eventHash!==actual)return fail("event_hash_mismatch",previous);
    previous=actual;
  }
  const payload=JSON.stringify({schema:bundle.schema,algorithm:bundle.algorithm,entries:bundle.entries});
  const digest=createHash("sha256").update(payload,"utf8").digest("hex");
  if(bundle.checkpoint.treeSize!==sequence)return fail("checkpoint_size_mismatch",previous);
  if(bundle.checkpoint.headHash!==previous)return fail("checkpoint_head_mismatch",previous);
  if(bundle.checkpoint.exportDigest!==digest)return fail("export_digest_mismatch",previous);
  if(expectedHeadHash!==undefined&&expectedHeadHash!==previous)return fail("external_checkpoint_mismatch",previous);
  return {valid:true,reason:"ok",headHash:previous};
}

export class PeerReliabilityStore {
  readonly db:DatabaseSync;
  private readonly expectedAuditHeadHash?:string;
  private transactionCounter=0;
  constructor(database:DatabaseSync|string=":memory:",options:PeerReliabilityStoreOptions={}){
    this.expectedAuditHeadHash=options.expectedAuditHeadHash;
    this.db=typeof database==="string"?new DatabaseSync(database):database;
    this.db.exec("PRAGMA busy_timeout=5000;");
    if(typeof database==="string"&&database!==":memory:")this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS fep_peer_outbox(
        peer_id TEXT NOT NULL,message_id TEXT NOT NULL,payload_json TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending','in_flight','delivered','dead')),
        attempts INTEGER NOT NULL DEFAULT 0,available_at INTEGER NOT NULL,
        lease_owner TEXT,lease_until INTEGER,last_error TEXT,
        created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,
        PRIMARY KEY(peer_id,message_id));
      CREATE INDEX IF NOT EXISTS fep_peer_outbox_due ON fep_peer_outbox(state,available_at,created_at);
      CREATE INDEX IF NOT EXISTS fep_peer_outbox_lease ON fep_peer_outbox(state,lease_until);
      CREATE TABLE IF NOT EXISTS fep_peer_audit(id INTEGER PRIMARY KEY AUTOINCREMENT,peer_id TEXT NOT NULL,message_id TEXT,event TEXT NOT NULL,detail_json TEXT NOT NULL,occurred_at INTEGER NOT NULL);
      CREATE INDEX IF NOT EXISTS fep_peer_audit_peer_time ON fep_peer_audit(peer_id,occurred_at);
    `);
    this.migrateAndVerifyAuditChain();
  }
  private auditHash(e:{chainSeq:number;id:number;peerId:string;messageId:string|null;event:string;detailJson:string;occurredAt:number;prevHash:string}):string {
    const canonical=JSON.stringify({schema:"aster-peer-audit-entry-v2",sequence:e.chainSeq,id:e.id,peer_id:e.peerId,message_id:e.messageId,
      event:e.event,detail_json:e.detailJson,occurred_at:e.occurredAt,previous_hash:e.prevHash});
    return createHash("sha256").update(canonical,"utf8").digest("hex");
  }
  private migrateAndVerifyAuditChain():void {
    const cols=this.db.prepare("PRAGMA table_info(fep_peer_audit)").all() as Array<{name:string}>,names=new Set(cols.map(c=>c.name));
    if(!names.has("chain_seq"))this.db.exec("ALTER TABLE fep_peer_audit ADD COLUMN chain_seq INTEGER");
    if(!names.has("prev_hash"))this.db.exec("ALTER TABLE fep_peer_audit ADD COLUMN prev_hash TEXT");
    if(!names.has("event_hash"))this.db.exec("ALTER TABLE fep_peer_audit ADD COLUMN event_hash TEXT");
    this.db.exec("CREATE UNIQUE INDEX IF NOT EXISTS fep_peer_audit_chain_seq ON fep_peer_audit(chain_seq) WHERE chain_seq IS NOT NULL");
    const pending=this.db.prepare("SELECT id,peer_id,message_id,event,detail_json,occurred_at FROM fep_peer_audit WHERE chain_seq IS NULL ORDER BY id").all() as any[];
    if(pending.length){
      const initialized=this.db.prepare("SELECT COUNT(*) AS count FROM fep_peer_audit WHERE chain_seq IS NOT NULL").get() as {count:number};
      if(Number(initialized.count)!==0)throw new Error("audit chain migration is partial; offline recovery required");
      this.db.exec("BEGIN IMMEDIATE");
      try{
        let seq=0,previous="0".repeat(64);
        const update=this.db.prepare("UPDATE fep_peer_audit SET chain_seq=?,prev_hash=?,event_hash=? WHERE id=?");
        for(const row of pending){
          seq++;
          const entry={chainSeq:seq,id:Number(row.id),peerId:String(row.peer_id),messageId:row.message_id===null?null:String(row.message_id),
            event:String(row.event),detailJson:String(row.detail_json),occurredAt:Number(row.occurred_at),prevHash:previous};
          const hash=this.auditHash(entry);update.run(seq,previous,hash,entry.id);previous=hash;
        }
        this.db.exec("COMMIT");
      }catch(error){this.db.exec("ROLLBACK");throw error;}
    }
    const result=this.verifyAuditIntegrity(this.expectedAuditHeadHash);
    if(!result.valid)throw new Error("peer audit integrity verification failed at startup: "+result.reason);
  }
  transaction<T>(work:()=>T):T {
    const savepoint="peer_reliability_"+(++this.transactionCounter);
    this.db.exec("SAVEPOINT "+savepoint);
    try {
      const result=work();
      this.db.exec("RELEASE SAVEPOINT "+savepoint);
      return result;
    } catch(error) {
      this.db.exec("ROLLBACK TO SAVEPOINT "+savepoint);
      this.db.exec("RELEASE SAVEPOINT "+savepoint);
      throw error;
    }
  }
  enqueue(peerId:string,messageId:string,payload:unknown,now=Date.now()):PeerOutboxItem {
    if(!peerId.trim()||!messageId.trim())throw new TypeError("peer and message identifiers are required");
    const encoded=JSON.stringify(payload);if(encoded===undefined)throw new TypeError("peer payload must be JSON serializable");
    this.db.prepare(`INSERT INTO fep_peer_outbox(peer_id,message_id,payload_json,state,attempts,available_at,created_at,updated_at)
      VALUES(?,?,?,'pending',0,?,?,?) ON CONFLICT(peer_id,message_id) DO NOTHING`).run(peerId,messageId,encoded,now,now,now);
    const item=this.get(peerId,messageId);if(!item)throw new Error("peer outbox enqueue failed");
    if(item.payload!==encoded)throw new Error("peer message identifier already exists with different payload");
    return item;
  }
  get(peerId:string,messageId:string):PeerOutboxItem|null {
    const r=this.db.prepare("SELECT * FROM fep_peer_outbox WHERE peer_id=? AND message_id=?").get(peerId,messageId) as any;
    return r?this.map(r):null;
  }
  private map(r:any):PeerOutboxItem{return {peerId:String(r.peer_id),messageId:String(r.message_id),payload:String(r.payload_json),
    state:r.state as PeerOutboxState,attempts:Number(r.attempts),availableAt:Number(r.available_at),
    leaseOwner:r.lease_owner===null?null:String(r.lease_owner),leaseUntil:r.lease_until===null?null:Number(r.lease_until),
    lastError:r.last_error===null?null:String(r.last_error)};}
  recoverExpired(now:number,maxAttempts:number):number {
    const result=this.db.prepare(`UPDATE fep_peer_outbox SET
      state=CASE WHEN attempts>=? THEN 'dead' ELSE 'pending' END,
      available_at=?,lease_owner=NULL,lease_until=NULL,
      last_error=COALESCE(last_error,'worker_lease_expired'),updated_at=?
      WHERE state='in_flight' AND lease_until<=?`).run(maxAttempts,now,now,now);
    return Number(result.changes);
  }
  claimDue(workerId:string,now:number,leaseMs:number,maxAttempts:number,limit=1):PeerOutboxItem[] {
    if(!workerId.trim()||leaseMs<1||maxAttempts<1||limit<1)throw new RangeError("invalid peer claim options");
    this.db.exec("BEGIN IMMEDIATE");
    try{
      this.recoverExpired(now,maxAttempts);
      const rows=this.db.prepare(`SELECT peer_id,message_id FROM fep_peer_outbox
        WHERE state='pending' AND available_at<=? AND attempts<? ORDER BY available_at,created_at LIMIT ?`).all(now,maxAttempts,limit) as any[];
      const update=this.db.prepare(`UPDATE fep_peer_outbox SET state='in_flight',attempts=attempts+1,
        lease_owner=?,lease_until=?,updated_at=? WHERE peer_id=? AND message_id=? AND state='pending'`);
      const claimed:PeerOutboxItem[]=[];
      for(const row of rows){update.run(workerId,now+leaseMs,now,row.peer_id,row.message_id);
        const item=this.get(String(row.peer_id),String(row.message_id));if(item?.state==="in_flight"&&item.leaseOwner===workerId)claimed.push(item);}
      this.db.exec("COMMIT");return claimed;
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  deferClaim(item:PeerOutboxItem,workerId:string,availableAt:number,now:number):void {
    const r=this.db.prepare(`UPDATE fep_peer_outbox SET state='pending',attempts=MAX(0,attempts-1),
      available_at=?,lease_owner=NULL,lease_until=NULL,updated_at=?
      WHERE peer_id=? AND message_id=? AND state='in_flight' AND lease_owner=?`).run(availableAt,now,item.peerId,item.messageId,workerId);
    if(Number(r.changes)!==1)throw new Error("peer outbox lease lost while deferring");
  }
  markDelivered(item:PeerOutboxItem,workerId:string,now:number):void {
    const r=this.db.prepare(`UPDATE fep_peer_outbox SET state='delivered',lease_owner=NULL,lease_until=NULL,
      last_error=NULL,updated_at=? WHERE peer_id=? AND message_id=? AND state='in_flight' AND lease_owner=?`)
      .run(now,item.peerId,item.messageId,workerId);
    if(Number(r.changes)!==1)throw new Error("peer outbox lease lost while completing");
  }
  scheduleFailure(item:PeerOutboxItem,workerId:string,error:string,availableAt:number,now:number,maxAttempts:number,retryable=true):"pending"|"dead" {
    const state:PeerOutboxState=retryable&&item.attempts<maxAttempts?"pending":"dead";
    const r=this.db.prepare(`UPDATE fep_peer_outbox SET state=?,available_at=?,lease_owner=NULL,lease_until=NULL,
      last_error=?,updated_at=? WHERE peer_id=? AND message_id=? AND state='in_flight' AND lease_owner=?`)
      .run(state,availableAt,error.slice(0,1000),now,item.peerId,item.messageId,workerId);
    if(Number(r.changes)!==1)throw new Error("peer outbox lease lost while recording failure");
    return state;
  }
  metrics(peerId:string):Omit<PeerMetrics,"circuitState"|"circuitFailures"|"circuitOpenedUntil"> {
    const r=this.db.prepare(`SELECT
      SUM(CASE WHEN state='pending' THEN 1 ELSE 0 END) pending,
      SUM(CASE WHEN state='in_flight' THEN 1 ELSE 0 END) in_flight,
      SUM(CASE WHEN state='delivered' THEN 1 ELSE 0 END) delivered,
      SUM(CASE WHEN state='dead' THEN 1 ELSE 0 END) dead,
      COALESCE(SUM(attempts),0) attempts,
      MAX(CASE WHEN state='delivered' THEN updated_at END) last_success_at,
      MAX(CASE WHEN last_error IS NOT NULL THEN updated_at END) last_failure_at
      FROM fep_peer_outbox WHERE peer_id=?`).get(peerId) as any;
    return {peerId,pending:Number(r.pending??0),inFlight:Number(r.in_flight??0),delivered:Number(r.delivered??0),
      dead:Number(r.dead??0),attempts:Number(r.attempts??0),lastSuccessAt:r.last_success_at===null?null:Number(r.last_success_at),
      lastFailureAt:r.last_failure_at===null?null:Number(r.last_failure_at)};
  }
  recordAudit(peerId:string,messageId:string|null,event:string,detail:unknown,now:number):void {
    const detailJson=JSON.stringify(detail??{});
    if(typeof detailJson!=="string")throw new TypeError("audit detail must be JSON serializable");
    const tail=this.db.prepare("SELECT chain_seq,event_hash FROM fep_peer_audit ORDER BY chain_seq DESC LIMIT 1").get() as {chain_seq:number;event_hash:string}|undefined;
    const chainSeq=Number(tail?.chain_seq??0)+1,prevHash=tail?.event_hash??"0".repeat(64);
    const idRow=this.db.prepare("SELECT MAX(COALESCE((SELECT MAX(id) FROM fep_peer_audit),0),COALESCE((SELECT seq FROM sqlite_sequence WHERE name='fep_peer_audit'),0))+1 AS id").get() as {id:number};
    const entry={chainSeq,id:Number(idRow.id),peerId,messageId,event,detailJson,occurredAt:now,prevHash};
    const eventHash=this.auditHash(entry);
    this.db.prepare("INSERT INTO fep_peer_audit(id,peer_id,message_id,event,detail_json,occurred_at,chain_seq,prev_hash,event_hash) VALUES(?,?,?,?,?,?,?,?,?)")
      .run(entry.id,peerId,messageId,event,detailJson,now,chainSeq,prevHash,eventHash);
  }
  verifyAuditIntegrity(expectedHeadHash?:string):{valid:boolean;entries:number;headHash:string;reason:string} {
    const rows=this.db.prepare("SELECT id,peer_id,message_id,event,detail_json,occurred_at,chain_seq,prev_hash,event_hash FROM fep_peer_audit ORDER BY chain_seq,id").all() as any[];
    let previous="0".repeat(64),sequence=0;
    for(const row of rows){
      sequence++;
      if(Number(row.chain_seq)!==sequence)return {valid:false,entries:rows.length,headHash:previous,reason:"sequence_gap_or_reordering"};
      if(String(row.prev_hash)!==previous)return {valid:false,entries:rows.length,headHash:previous,reason:"previous_hash_mismatch"};
      const entry={chainSeq:sequence,id:Number(row.id),peerId:String(row.peer_id),messageId:row.message_id===null?null:String(row.message_id),
        event:String(row.event),detailJson:String(row.detail_json),occurredAt:Number(row.occurred_at),prevHash:previous};
      const actual=this.auditHash(entry);
      if(String(row.event_hash)!==actual)return {valid:false,entries:rows.length,headHash:previous,reason:"event_hash_mismatch"};
      previous=actual;
    }
    if(expectedHeadHash!==undefined&&expectedHeadHash!==previous)return {valid:false,entries:rows.length,headHash:previous,reason:"external_checkpoint_mismatch"};
    return {valid:true,entries:rows.length,headHash:previous,reason:"ok"};
  }
  exportAuditBundle():PeerAuditExportBundle {
    const check=this.verifyAuditIntegrity();if(!check.valid)throw new Error("cannot export invalid audit chain: "+check.reason);
    const rows=this.db.prepare("SELECT id,peer_id,message_id,event,detail_json,occurred_at,chain_seq,prev_hash,event_hash FROM fep_peer_audit ORDER BY chain_seq").all() as any[];
    const entries=rows.map(r=>({sequence:Number(r.chain_seq),id:Number(r.id),peerId:String(r.peer_id),messageId:r.message_id===null?null:String(r.message_id),
      event:String(r.event),detailJson:String(r.detail_json),occurredAt:Number(r.occurred_at),previousHash:String(r.prev_hash),eventHash:String(r.event_hash)}));
    const payload=JSON.stringify({schema:"aster-peer-audit-export-v2",algorithm:"sha256-chain-v1",entries});
    const exportDigest=createHash("sha256").update(payload,"utf8").digest("hex");
    return {schema:"aster-peer-audit-export-v2",algorithm:"sha256-chain-v1",exportedAt:new Date().toISOString(),entries,
      checkpoint:{treeSize:entries.length,headHash:check.headHash,exportDigest}};
  }
  audit(peerId?:string,limit=100):Array<{id:number;peerId:string;messageId:string|null;event:string;detail:unknown;occurredAt:number}> {
    const rows=(peerId?this.db.prepare("SELECT * FROM fep_peer_audit WHERE peer_id=? ORDER BY chain_seq DESC LIMIT ?").all(peerId,limit):this.db.prepare("SELECT * FROM fep_peer_audit ORDER BY chain_seq DESC LIMIT ?").all(limit)) as any[];
    return rows.map(r=>({id:Number(r.id),peerId:String(r.peer_id),messageId:r.message_id===null?null:String(r.message_id),event:String(r.event),detail:JSON.parse(String(r.detail_json)),occurredAt:Number(r.occurred_at)}));
  }
  peerIds():string[] { return (this.db.prepare("SELECT peer_id FROM fep_peer_outbox GROUP BY peer_id ORDER BY peer_id").all() as any[]).map(r=>String(r.peer_id)); }
  aggregateMetrics():{peers:number;pending:number;inFlight:number;delivered:number;dead:number;attempts:number} {
    const r=this.db.prepare("SELECT COUNT(DISTINCT peer_id) peers,SUM(state='pending') pending,SUM(state='in_flight') in_flight,SUM(state='delivered') delivered,SUM(state='dead') dead,COALESCE(SUM(attempts),0) attempts FROM fep_peer_outbox").get() as any;
    return {peers:Number(r.peers??0),pending:Number(r.pending??0),inFlight:Number(r.in_flight??0),delivered:Number(r.delivered??0),dead:Number(r.dead??0),attempts:Number(r.attempts??0)};
  }
  deadLetters(peerId?:string):PeerOutboxItem[] {
    const rows=(peerId?this.db.prepare("SELECT * FROM fep_peer_outbox WHERE state='dead' AND peer_id=? ORDER BY updated_at").all(peerId):this.db.prepare("SELECT * FROM fep_peer_outbox WHERE state='dead' ORDER BY updated_at").all()) as any[];
    return rows.map(r=>this.map(r));
  }
  retryDeadLetter(peerId:string,messageId:string,now:number):PeerOutboxItem {
    return this.transaction(()=>{
      const r=this.db.prepare("UPDATE fep_peer_outbox SET state='pending',attempts=0,available_at=?,lease_owner=NULL,lease_until=NULL,last_error=NULL,updated_at=? WHERE peer_id=? AND message_id=? AND state='dead'").run(now,now,peerId,messageId);
      if(Number(r.changes)!==1)throw new Error("dead letter not found or no longer dead");
      this.recordAudit(peerId,messageId,"dead_letter_manual_replay",{operatorAction:"retry",attemptsReset:true},now);
      const item=this.get(peerId,messageId);if(!item)throw new Error("dead letter disappeared after retry");return item;
    });
  }
  close():void{this.db.close();}
}

export class PeerReliability {
  readonly circuit:PeerCircuitBreaker;
  private readonly now:()=>number;
  private readonly random:()=>number;
  private readonly maxAttempts:number;
  private readonly leaseMs:number;
  private readonly circuitResetMs:number;
  private readonly policy:PeerRetryPolicy;
  constructor(readonly store:PeerReliabilityStore,options:PeerReliabilityOptions={}){
    this.now=options.now??Date.now;this.random=options.random??Math.random;
    this.maxAttempts=options.maxAttempts??8;this.leaseMs=options.leaseMs??30_000;
    this.circuitResetMs=options.circuitResetMs??30_000;
    this.policy={baseDelayMs:options.baseDelayMs??1_000,maxDelayMs:options.maxDelayMs??60_000,jitterRatio:options.jitterRatio??0.2};
    this.circuit=new PeerCircuitBreaker(options.circuitFailureThreshold??3,this.circuitResetMs);
  }
  enqueue(peerId:string,messageId:string,payload:unknown):PeerOutboxItem{return this.store.enqueue(peerId,messageId,payload,this.now());}
  async processOne(workerId:string,deliver:(peerId:string,payload:string,messageId:string)=>Promise<unknown>):Promise<PeerProcessResult>{
    const now=this.now(),claimed=this.store.claimDue(workerId,now,this.leaseMs,this.maxAttempts,1)[0];
    if(!claimed)return {status:"idle"};
    if(!this.circuit.tryAcquire(claimed.peerId,now)){
      const circuit=this.circuit.snapshot(claimed.peerId),retryAt=circuit.openedUntil??now+this.circuitResetMs;
      this.store.transaction(()=>{
        this.store.deferClaim(claimed,workerId,retryAt,now);
        this.store.recordAudit(claimed.peerId,claimed.messageId,"circuit_open_defer",{workerId,retryAt},now);
      });
      return {status:"circuit_open",item:claimed,retryAt};
    }
    try{
      await deliver(claimed.peerId,claimed.payload,claimed.messageId);
      const deliveredAt=this.now();
      this.store.transaction(()=>{
        this.store.markDelivered(claimed,workerId,deliveredAt);
        this.store.recordAudit(claimed.peerId,claimed.messageId,"delivery_succeeded",{workerId,attempt:claimed.attempts},deliveredAt);
      });
      this.circuit.recordSuccess(claimed.peerId);
      return {status:"delivered",item:claimed};
    }catch(error){
      const at=this.now(),message=error instanceof Error?error.message:String(error);
      const retryable=!(error&&typeof error==="object"&&"retryable" in error&&(error as {retryable?:boolean}).retryable===false);
      const retryAt=at+calculatePeerRetryDelay(claimed.attempts,this.policy,this.random);
      const state=this.store.transaction(()=>{
        const nextState=this.store.scheduleFailure(claimed,workerId,message,retryAt,at,this.maxAttempts,retryable);
        this.store.recordAudit(claimed.peerId,claimed.messageId,retryable?"retry_scheduled":"dead_lettered",
          {workerId,attempt:claimed.attempts,retryAt,retryable,error:message},at);
        return nextState;
      });
      if(retryable)this.circuit.recordFailure(claimed.peerId,at);
      else this.circuit.recordSuccess(claimed.peerId);
      return state==="pending"?{status:"retry_scheduled",item:claimed,retryAt,error:message}:
        {status:"dead",item:claimed,error:message};
    }
  }
  metrics(peerId:string):PeerMetrics {
    const stored=this.store.metrics(peerId),circuit=this.circuit.snapshot(peerId);
    return {...stored,circuitState:circuit.state,circuitFailures:circuit.failures,circuitOpenedUntil:circuit.openedUntil};
  }
  recoverExpiredLeases():number{return this.store.recoverExpired(this.now(),this.maxAttempts);}
}
