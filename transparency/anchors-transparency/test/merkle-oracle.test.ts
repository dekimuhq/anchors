// Cross-implementation conformance: vectors from transparency-dev/merkle (Apache-2.0).
// See test/vectors/transparency-dev-merkle.json for provenance (repo, commit, paths).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { hashLeaf, hashNode, sha256, verifyInclusionProof, verifyConsistencyProof } from "../src/rfc6962.ts";
import { merkleRoot, auditPath, consistencyPath } from "../src/tree.ts";

interface IncVec { src: string; desc: string; leafIndex: number; treeSize: number; rootHex: string; leafHashHex: string; proofHex: string[]; wantValid: boolean }
interface ConVec { src: string; desc: string; size1: number; size2: number; root1Hex: string; root2Hex: string; proofHex: string[]; wantValid: boolean }

const V = JSON.parse(readFileSync(new URL("./vectors/transparency-dev-merkle.json", import.meta.url), "utf8"));
const h = (x: string) => Buffer.from(x, "hex");
const inclusion: IncVec[] = V.inclusion;
const consistency: ConVec[] = V.consistency;
const leafHashes: Buffer[] = V.referenceTree.leafHashesHex.map(h);
const rootsBySize: Buffer[] = V.referenceTree.rootsBySizeHex.map(h);

// Upstream vectors our verifiers currently disagree with. Each entry is asserted to STILL
// diverge, so fixing the verifier fails this list and forces its removal (no silent drift).
// inclusion: truncated/short proofs accepted (final `sn === 0` check from RFC 9162 §2.1.3.2 absent).
const KNOWN_INCLUSION_DIVERGENCES = new Set([
  "testdata/inclusion/0/treeSize-mul-@2.json",
  "testdata/inclusion/1/treeSize-mul-@2.json",
  "testdata/inclusion/2/treeSize-mul-@2.json",
  "testdata/inclusion/3/leafIdx-sub-@1.json",
  "testdata/inclusion/4/treeSize-mul-@2.json",
  "testdata/inclusion/single-entry/empty-root-and-leaf.json",
]);
// consistency: first=0 accepted by design (upstream rejects); short proofs throw instead of returning false.
const KNOWN_CONSISTENCY_DIVERGENCES = new Set([
  "testdata/consistency/1/size1-sub-@1.json",
  "testdata/consistency/2/empty-proof.json",
  "testdata/consistency/3/size1-XOR-@2.json",
  "testdata/consistency/4/empty-proof.json",
  "testdata/consistency/additional/consistency-check-on-empty-tree-size1-is-zero-is-useless.json",
  "testdata/consistency/additional/size1-is-zero-and-does-not-equal-size2.json",
  "testdata/consistency/additional/size1-is-zero-and-size2-is-not-zero.json",
  "testdata/consistency/additional/sizes-are-equal-zero-and-proof-is-empty.json",
]);
const run = <T>(f: () => T): T | "THROWS" => { try { return f(); } catch { return "THROWS"; } };

test("oracle hashes: leaf / node / empty-root constants", () => {
  for (const v of V.hashVectors) {
    if (v.kind === "leaf") assert.equal(hashLeaf(h(v.inputHex)).toString("hex"), v.wantHex, v.desc);
    else if (v.kind === "node") assert.equal(hashNode(h(v.leftHex), h(v.rightHex)).toString("hex"), v.wantHex, v.desc);
    else assert.equal(sha256(Buffer.alloc(0)).toString("hex"), v.wantHex, v.desc);
  }
});

test("oracle reference tree: leaf hashes and roots for sizes 1..8", () => {
  const inputs: string[] = V.referenceTree.leafInputsHex;
  inputs.forEach((x, i) => assert.ok(hashLeaf(h(x)).equals(leafHashes[i]!), `leaf ${i}`));
  for (let n = 1; n <= 8; n++) assert.ok(merkleRoot(leafHashes.slice(0, n)).equals(rootsBySize[n - 1]!), `root size ${n}`);
});

test("oracle inclusion vectors: verifyInclusionProof matches upstream verdict (except known divergences)", () => {
  assert.ok(inclusion.length > 0);
  for (const v of inclusion) {
    const got = run(() => verifyInclusionProof(h(v.leafHashHex), v.leafIndex, v.treeSize, v.proofHex.map(h), h(v.rootHex)));
    if (KNOWN_INCLUSION_DIVERGENCES.has(v.src)) assert.notEqual(got, v.wantValid, `fixed? remove from known list: ${v.src}`);
    else assert.equal(got, v.wantValid, `${v.src}: ${v.desc}`);
  }
});

test("oracle consistency vectors: verifyConsistencyProof matches upstream verdict (except known divergences)", () => {
  assert.ok(consistency.length > 0);
  for (const v of consistency) {
    const got = run(() => verifyConsistencyProof(v.size1, v.size2, v.proofHex.map(h), h(v.root1Hex), h(v.root2Hex)));
    if (KNOWN_CONSISTENCY_DIVERGENCES.has(v.src)) assert.notEqual(got, v.wantValid, `fixed? remove from known list: ${v.src}`);
    else assert.equal(got, v.wantValid, `${v.src}: ${v.desc}`);
  }
});

test("oracle: our auditPath/consistencyPath reproduce upstream positive proofs on the reference tree", () => {
  let checkedInc = 0, checkedCon = 0;
  for (const v of inclusion) {
    if (!v.wantValid || v.treeSize < 1 || v.treeSize > 8) continue;
    if (!rootsBySize[v.treeSize - 1]!.equals(h(v.rootHex))) continue;
    assert.deepEqual(auditPath(leafHashes.slice(0, v.treeSize), v.leafIndex).map(b => b.toString("hex")), v.proofHex, v.src);
    checkedInc++;
  }
  for (const v of consistency) {
    if (!v.wantValid || v.size1 < 1 || v.size2 > 8 || v.size1 >= v.size2) continue;
    if (!rootsBySize[v.size2 - 1]!.equals(h(v.root2Hex))) continue;
    assert.deepEqual(consistencyPath(leafHashes, v.size1, v.size2).map(b => b.toString("hex")), v.proofHex, v.src);
    checkedCon++;
  }
  assert.ok(checkedInc > 0 && checkedCon > 0);
});
