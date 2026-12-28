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
