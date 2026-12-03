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

// Deliberate divergences: we are STRICTER than upstream. Each must stay rejected by us.
// - Malformed roots: upstream compares equal-size roots byte-for-byte and accepts two equal
//   12-byte values; we reject any root that is not a 32-byte SHA-256 output.
const STRICTER_THAN_UPSTREAM = new Set([
  "testdata/consistency/additional/sizes-are-equal-one-and-proof-is-empty.json",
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

test("oracle inclusion vectors: verifyInclusionProof matches upstream verdict on every vector", () => {
  assert.ok(inclusion.length > 0);
  for (const v of inclusion) {
    const got = run(() => verifyInclusionProof(h(v.leafHashHex), v.leafIndex, v.treeSize, v.proofHex.map(h), h(v.rootHex)));
    assert.equal(got, v.wantValid, `${v.src}: ${v.desc}`);
  }
});

test("oracle consistency vectors: verifyConsistencyProof matches upstream verdict (stricter on malformed roots)", () => {
  assert.ok(consistency.length > 0);
  for (const v of consistency) {
    const got = run(() => verifyConsistencyProof(v.size1, v.size2, v.proofHex.map(h), h(v.root1Hex), h(v.root2Hex)));
    if (STRICTER_THAN_UPSTREAM.has(v.src)) assert.equal(got, false, `${v.src}: must stay rejected`);
    else assert.equal(got, v.wantValid, `${v.src}: ${v.desc}`);
  }
});

test("oracle consistency vectors with placeholder roots: same verdict once roots are 32 bytes", () => {
  // Upstream's consistency check never inspects root length, so its "don't care" 12-byte roots
  // carry no meaning. Our length check would reject them before the size/proof logic runs;
  // swapping in sha256(root) (equal stays equal) makes each vector exercise that logic.
  const fix = (x: Buffer): Buffer => (x.length === 32 ? x : sha256(x));
  let rerun = 0;
  for (const v of consistency) {
    const r1 = h(v.root1Hex), r2 = h(v.root2Hex);
    if (r1.length === 32 && r2.length === 32) continue;
    rerun++;
    const got = run(() => verifyConsistencyProof(v.size1, v.size2, v.proofHex.map(h), fix(r1), fix(r2)));
    assert.equal(got, v.wantValid, `${v.src} (32-byte roots): ${v.desc}`);
  }
  assert.ok(rerun > 0);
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
