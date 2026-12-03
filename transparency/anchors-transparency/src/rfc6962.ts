import * as crypto from "node:crypto";

export function sha256(b: Buffer): Buffer {
  return crypto.createHash("sha256").update(b).digest();
}

/** RFC 6962 §2.1 leaf hash: SHA-256(0x00 ‖ data). */
export function hashLeaf(data: Buffer): Buffer {
  return sha256(Buffer.concat([Buffer.of(0x00), data]));
}

/** RFC 6962 §2.1 node hash: SHA-256(0x01 ‖ left ‖ right). */
export function hashNode(left: Buffer, right: Buffer): Buffer {
  return sha256(Buffer.concat([Buffer.of(0x01), left, right]));
}

const HASH_LEN = 32;
const isHash = (b: Buffer): boolean => b.length === HASH_LEN;
// Arithmetic, not `>>`/`&`: JS bitwise ops truncate to int32 and would corrupt tree sizes ≥ 2^31.
const half = (n: number): number => Math.floor(n / 2);

/**
 * Inclusion-proof verification, RFC 9162 §2.1.3.2 (the RFC 6962 algorithm made
 * exact). Rejects a path that is too short or too long (`sn` must reach 0 exactly
 * when the path ends, never before) and any hash that is not 32 bytes.
 * Cross-checked against transparency-dev/merkle (test/merkle-oracle.test.ts).
 */
export function verifyInclusionProof(
  leaf: Buffer,
  index: number,
  treeSize: number,
  path: Buffer[],
  expectedRoot: Buffer,
): boolean {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(treeSize) || index < 0) return false;
  if (index >= treeSize) return false;
  if (!isHash(leaf) || !isHash(expectedRoot) || !path.every(isHash)) return false;
  let hash = leaf;
  let fn = index;
  let sn = treeSize - 1;
  for (const sibling of path) {
    if (sn === 0) return false; // path longer than the tree is deep
    if (fn % 2 === 1 || fn === sn) {
      hash = hashNode(sibling, hash);
      while (fn % 2 === 0 && fn !== 0) { fn = half(fn); sn = half(sn); }
    } else {
      hash = hashNode(hash, sibling);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && hash.equals(expectedRoot); // sn > 0 = path too short
}

/**
 * Consistency-proof verification, RFC 9162 §2.1.4.2. Edge cases follow
 * transparency-dev/merkle: first = 0 is always rejected (a consistency check
 * against the empty tree proves nothing, and accepting it would let a caller-
 * supplied size skip the check); equal sizes need equal roots and an empty proof;
 * any other empty proof is rejected. Malformed input returns false, never throws.
 */
export function verifyConsistencyProof(
  first: number,
  second: number,
  proof: Buffer[],
  firstRoot: Buffer,
  secondRoot: Buffer,
): boolean {
  if (!Number.isSafeInteger(first) || !Number.isSafeInteger(second) || first < 0) return false;
  if (first > second) return false;
  if (!isHash(firstRoot) || !isHash(secondRoot) || !proof.every(isHash)) return false;
  if (first === 0) return false;
  if (first === second) return proof.length === 0 && firstRoot.equals(secondRoot);
  if (proof.length === 0) return false;
  const node = proof.slice();
  let fn = first - 1;
  let sn = second - 1;
  while (fn % 2 === 1) { fn = half(fn); sn = half(sn); }
  // fn === 0 here iff `first` is a power of two: the old root is implicit, so seed with it.
  let fr = fn !== 0 ? node.shift()! : firstRoot;
  let sr = fr;
  for (const c of node) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      fr = hashNode(c, fr);
      sr = hashNode(c, sr);
      while (fn % 2 === 0 && fn !== 0) { fn = half(fn); sn = half(sn); }
    } else {
      sr = hashNode(sr, c);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && fr.equals(firstRoot) && sr.equals(secondRoot);
}
