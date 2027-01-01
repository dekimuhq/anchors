/**
 * AActR hybrid issuance: `mintActionV2` emits `sig2` + `sigMinAlg`, and the
 * public `verifyReceipt` refuses a receipt that lost or faked its second
 * signature.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  generateMlDsaKeypair,
  toMlDsaSecret,
  type Envelope,
  type FamilyVerifyResult,
} from "@dekimuhq/anchors-envelope";
import { verifyReceipt } from "../src/index.ts";
import { mintActionV2 } from "../src/issue/mint-v2.ts";
import { baseInput, makeResolveKey } from "./_helpers/fixtures.ts";

const pq = generateMlDsaKeypair("trial-pq-1");
const hybrid = () => ({
  ...baseInput(),
  sig2: { mlDsa: toMlDsaSecret(pq) },
  sigMinAlg: "ml-dsa-65" as const,
});
const check = async (e: Envelope) =>
  (await verifyReceipt(e, {
    resolveKey: makeResolveKey(),
    // The ML-DSA key the issuer published, held by the verifier.
    resolveSig2Key: () => pq.publicKeyRaw,
  })) as FamilyVerifyResult;

test("H1: mints both signatures and verifies", async () => {
  const e = await mintActionV2(hybrid());
  assert.equal(e.sig2_alg, "ml-dsa-65");
  assert.equal(e.sig_min_alg, "ml-dsa-65");
  assert.ok(e.sig && e.sig2);
  assert.equal((await check(e)).signature_valid, true);
});

test("H2: without sig2 the envelope carries no hybrid field", async () => {
  const e = await mintActionV2(baseInput());
  for (const f of ["sig2", "sig2_alg", "sig2_key", "sig_min_alg"]) assert.equal(f in e, false, f);
});

test("H3: each signature is required", async () => {
  const e = await mintActionV2(hybrid());
  const other = await mintActionV2(hybrid());
  const { sig2: _dropped, ...stripped } = e;
  assert.equal((await check(stripped as Envelope)).reason, "sig_min_alg_unsatisfied:ml-dsa-65");
  assert.equal((await check({ ...e, sig2: other.sig2! })).signature_valid, false);
  assert.equal((await check({ ...e, sig: other.sig })).signature_valid, false);
});

test("H4: refuses a posture it cannot meet", async () => {
  await assert.rejects(() => mintActionV2({ ...baseInput(), sigMinAlg: "ml-dsa-65" }), /requires sig2/);
  await assert.rejects(() => mintActionV2({ ...baseInput(), sig2: {} as never }), /requires mlDsa/);
  await assert.rejects(() => mintActionV2({ ...hybrid(), sigMinAlg: "ml-dsa-87" as never }), /not supported/);
});
