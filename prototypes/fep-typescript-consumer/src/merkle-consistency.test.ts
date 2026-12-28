import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createMerkleConsistencyProof, merkleRoot, verifyMerkleConsistencyProof } from "./merkle-transparency.js";

const digest=(value:string)=>createHash("sha256").update(value).digest("hex");

test("consistency proofs verify every append-only prefix across uneven tree sizes",()=>{
  for(let newSize=1;newSize<=40;newSize++) {
    const entries=Array.from({length:newSize},(_,i)=>digest("fep-log-entry-"+i));
    const newRoot=merkleRoot(entries);
    for(let oldSize=1;oldSize<=newSize;oldSize++) {
      const proof=createMerkleConsistencyProof(entries,oldSize);
      const oldRoot=merkleRoot(entries.slice(0,oldSize));
      assert.equal(verifyMerkleConsistencyProof(proof,oldRoot,newRoot),true,
        `oldSize=${oldSize}, newSize=${newSize}, proof=${JSON.stringify(proof.proof)}`);
      assert.equal(proof.old_tree_size,oldSize);
      assert.equal(proof.new_tree_size,newSize);
    }
  }
});

test("consistency proofs reject tampered paths, roots, sizes and malformed hashes",()=>{
  const entries=Array.from({length:19},(_,i)=>digest("tamper-case-"+i));
  const proof=createMerkleConsistencyProof(entries,7);
  const oldRoot=merkleRoot(entries.slice(0,7)),newRoot=merkleRoot(entries);
  assert.equal(verifyMerkleConsistencyProof({...proof,proof:[...proof.proof.slice(0,-1),digest("altered")]},oldRoot,newRoot),false);
  assert.equal(verifyMerkleConsistencyProof(proof,digest("wrong-old"),newRoot),false);
  assert.equal(verifyMerkleConsistencyProof(proof,oldRoot,digest("wrong-new")),false);
  assert.equal(verifyMerkleConsistencyProof({...proof,old_tree_size:0},oldRoot,newRoot),false);
  assert.equal(verifyMerkleConsistencyProof({...proof,new_tree_size:6},oldRoot,newRoot),false);
  assert.equal(verifyMerkleConsistencyProof({...proof,proof:["invalid"]},oldRoot,newRoot),false);
});

test("equal-size trees require identical roots and an empty proof",()=>{
  const entries=[digest("one"),digest("two"),digest("three")],root=merkleRoot(entries);
  assert.equal(verifyMerkleConsistencyProof(createMerkleConsistencyProof(entries,3),root,root),true);
  assert.equal(verifyMerkleConsistencyProof({old_tree_size:3,new_tree_size:3,proof:[digest("extra")]},root,root),false);
  assert.equal(verifyMerkleConsistencyProof({old_tree_size:3,new_tree_size:3,proof:[]},root,digest("different")),false);
});

test("proof generation rejects invalid prefix sizes",()=>{
  const entries=[digest("one"),digest("two")];
  assert.throws(()=>createMerkleConsistencyProof(entries,0),RangeError);
  assert.throws(()=>createMerkleConsistencyProof(entries,3),RangeError);
});
