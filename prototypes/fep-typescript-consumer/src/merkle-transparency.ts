import { createHash } from "node:crypto";

/**
 * Compact RFC-6962-style Merkle inclusion proofs over transparency-log entry hashes.
 * Log entry hashes are already SHA-256 digests; leaf and node domains are separated
 * with 0x00 and 0x01 respectively. Proofs establish inclusion under a trusted root,
 * not consistency between two tree sizes.
 */
export interface MerkleInclusionProof {
  tree_size: number;
  leaf_index: number;
  leaf_hash: string;
  audit_path: string[];
}
const HEX=/^[a-f0-9]{64}$/;
const sha=(bytes:Buffer|string)=>createHash("sha256").update(bytes).digest("hex");
const leaf=(entryHash:string)=>sha(Buffer.concat([Buffer.from([0]),Buffer.from(entryHash,"hex")]));
const node=(left:string,right:string)=>sha(Buffer.concat([Buffer.from([1]),Buffer.from(left,"hex"),Buffer.from(right,"hex")]));
function largestPowerOfTwoLessThan(n:number):number {
  if(!Number.isSafeInteger(n)||n<2)throw new RangeError("tree size must be at least two");
  let k=1;while(k*2<n)k*=2;return k;
}
function root(hashes:string[]):string {
  if(hashes.length===0)throw new RangeError("Merkle tree must not be empty");
  if(hashes.length===1)return leaf(hashes[0]);
  const k=largestPowerOfTwoLessThan(hashes.length);
  return node(root(hashes.slice(0,k)),root(hashes.slice(k)));
}
export function merkleRoot(entryHashes:string[]):string {
  if(!Array.isArray(entryHashes)||entryHashes.length===0||entryHashes.some(h=>typeof h!=="string"||!HEX.test(h)))
    throw new TypeError("entry hashes must be a non-empty array of lowercase SHA-256 hex digests");
  return root(entryHashes);
}
function inclusionPath(hashes:string[],index:number):string[] {
  if(hashes.length===1)return [];
  const k=largestPowerOfTwoLessThan(hashes.length);
  if(index<k)return [...inclusionPath(hashes.slice(0,k),index),root(hashes.slice(k))];
  return [...inclusionPath(hashes.slice(k),index-k),root(hashes.slice(0,k))];
}
export function createMerkleInclusionProof(entryHashes:string[],leafIndex:number):MerkleInclusionProof {
  const treeRoot=merkleRoot(entryHashes);
  if(!Number.isSafeInteger(leafIndex)||leafIndex<0||leafIndex>=entryHashes.length)
    throw new RangeError("leaf index is outside the Merkle tree");
  return {tree_size:entryHashes.length,leaf_index:leafIndex,leaf_hash:entryHashes[leafIndex],
    audit_path:inclusionPath(entryHashes,leafIndex)};
}
function verifyPath(leafHash:string,index:number,size:number,path:string[]):string|null {
  if(size===1)return path.length===0?leaf(leafHash):null;
  if(path.length===0)return null;
  const k=largestPowerOfTwoLessThan(size),sibling=path[path.length-1];
  if(!HEX.test(sibling))return null;
  const rest=path.slice(0,-1);
  if(index<k) {
    const left=verifyPath(leafHash,index,k,rest);
    return left?node(left,sibling):null;
  }
  const right=verifyPath(leafHash,index-k,size-k,rest);
  return right?node(sibling,right):null;
}
export function verifyMerkleInclusionProof(proof:MerkleInclusionProof,expectedRoot:string):boolean {
  if(!proof||!Number.isSafeInteger(proof.tree_size)||proof.tree_size<1||
    !Number.isSafeInteger(proof.leaf_index)||proof.leaf_index<0||proof.leaf_index>=proof.tree_size||
    typeof proof.leaf_hash!=="string"||!HEX.test(proof.leaf_hash)||!Array.isArray(proof.audit_path)||
    proof.audit_path.some(h=>typeof h!=="string"||!HEX.test(h))||typeof expectedRoot!=="string"||!HEX.test(expectedRoot))return false;
  const actual=verifyPath(proof.leaf_hash,proof.leaf_index,proof.tree_size,proof.audit_path);
  return actual!==null&&actual===expectedRoot;
}


/**
 * RFC-6962-style consistency proof between an older tree and an append-only
 * larger tree. The proof demonstrates that the old root is a prefix of the
 * newer tree; it does not establish that either root is globally latest.
 */
export interface MerkleConsistencyProof {
  old_tree_size:number;
  new_tree_size:number;
  proof:string[];
}
function consistencySubproof(oldSize:number,hashes:string[],complete:boolean):string[] {
  const size=hashes.length;
  if(oldSize===size)return complete?[]:[root(hashes)];
  const k=largestPowerOfTwoLessThan(size);
  if(oldSize<=k)
    return [...consistencySubproof(oldSize,hashes.slice(0,k),complete),root(hashes.slice(k))];
  return [...consistencySubproof(oldSize-k,hashes.slice(k),false),root(hashes.slice(0,k))];
}
export function createMerkleConsistencyProof(entryHashes:string[],oldTreeSize:number):MerkleConsistencyProof {
  merkleRoot(entryHashes);
  if(!Number.isSafeInteger(oldTreeSize)||oldTreeSize<1||oldTreeSize>entryHashes.length)
    throw new RangeError("old tree size must be within the new tree");
  return {old_tree_size:oldTreeSize,new_tree_size:entryHashes.length,
    proof:oldTreeSize===entryHashes.length?[]:consistencySubproof(oldTreeSize,entryHashes,true)};
}
export function verifyMerkleConsistencyProof(proof:MerkleConsistencyProof,oldRoot:string,newRoot:string):boolean {
  if(!proof||!Number.isSafeInteger(proof.old_tree_size)||!Number.isSafeInteger(proof.new_tree_size)||
    proof.old_tree_size<1||proof.new_tree_size<proof.old_tree_size||!HEX.test(oldRoot)||!HEX.test(newRoot)||
    !Array.isArray(proof.proof)||proof.proof.some(h=>typeof h!=="string"||!HEX.test(h)))return false;
  const oldSize=proof.old_tree_size,newSize=proof.new_tree_size;
  if(oldSize===newSize)return proof.proof.length===0&&oldRoot===newRoot;
  let fn=oldSize-1,sn=newSize-1,index=0;
  while((fn&1)===1){fn>>=1;sn>>=1;}
  let fr:string,sr:string;
  if(fn===0){fr=oldRoot;sr=oldRoot;}
  else {
    if(proof.proof.length===0)return false;
    fr=proof.proof[0];sr=proof.proof[0];index=1;
  }
  for(;index<proof.proof.length;index++){
    const c=proof.proof[index];
    if(sn===0)return false;
    if((fn&1)===1||fn===sn){
      fr=node(c,fr);sr=node(c,sr);
      while(fn!==0&&(fn&1)===0){fn>>=1;sn>>=1;}
    } else {
      sr=node(sr,c);
    }
    fn>>=1;sn>>=1;
  }
  return sn===0&&fr===oldRoot&&sr===newRoot;
}
