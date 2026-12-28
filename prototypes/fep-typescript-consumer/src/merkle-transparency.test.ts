import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createMerkleInclusionProof, merkleRoot, verifyMerkleInclusionProof } from "./merkle-transparency.js";

const digest=(value:string)=>createHash("sha256").update(value).digest("hex");

test("Merkle inclusion proofs verify for every leaf across uneven tree sizes",()=>{
  for(let size=1;size<=17;size++) {
    const entries=Array.from({length:size},(_,i)=>digest("entry-"+i));
    const treeRoot=merkleRoot(entries);
    for(let index=0;index<size;index++) {
      const proof=createMerkleInclusionProof(entries,index);
      assert.equal(verifyMerkleInclusionProof(proof,treeRoot),true,`size=${size}, index=${index}`);
      assert.ok(proof.audit_path.length<=Math.ceil(Math.log2(size)));
    }
  }
});

test("Merkle inclusion proofs reject altered leaves, paths, roots and malformed indices",()=>{
  const entries=Array.from({length:9},(_,i)=>digest("record-"+i));
  const proof=createMerkleInclusionProof(entries,5),treeRoot=merkleRoot(entries);
  assert.equal(verifyMerkleInclusionProof({...proof,leaf_hash:digest("tampered")},treeRoot),false);
  assert.equal(verifyMerkleInclusionProof({...proof,audit_path:[...proof.audit_path.slice(0,-1),digest("tampered")]},treeRoot),false);
  assert.equal(verifyMerkleInclusionProof(proof,digest("wrong-root")),false);
  assert.equal(verifyMerkleInclusionProof({...proof,leaf_index:9},treeRoot),false);
  assert.equal(verifyMerkleInclusionProof({...proof,audit_path:[...proof.audit_path,"not-a-digest"]},treeRoot),false);
});

test("Merkle tree input validation rejects empty and malformed entry lists",()=>{
  assert.throws(()=>merkleRoot([]),TypeError);
  assert.throws(()=>merkleRoot(["bad"]),TypeError);
  assert.throws(()=>createMerkleInclusionProof([digest("one")],1),RangeError);
});
