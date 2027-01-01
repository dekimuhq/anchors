/**
 * APR hybrid issuance: `mintAprV2` forwards `sig2` + `sigMinAlg`, and the public
 * `verifyReceipt` refuses a receipt that lost or faked its second signature, or
 * a classical-only receipt once the issuer's mandate is in force.
 *
 * The mandate is a stub here (`@dekimuhq/anchors-trusted-issuers` does not
 * resolve from a family). Its date policy is tested in that package.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  generateMlDsaKeypair,
  toMlDsaSecret,
  signEnvelope,
  keyObjectFromSeed,
  type Envelope,
  type FamilyVerifyResult,
  type VerifyIssuerTrust,
  type VerifyIssuerPqc,
} from "@dekimuhq/anchors-envelope";
import { verifyReceipt } from "../src/index.ts";
import { mintAprV2, type MintAprV2Input } from "../src/issue/mint-v2.ts";
import { generateKeypair } from "../src/issue/keys.ts";

const ed = generateKeypair("trial-1");
const pq = generateMlDsaKeypair("trial-pq-1");

const spki = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(ed.publicKey)]);
const resolveKey = async () => spki;
/** The ML-DSA key the issuer published, held by the verifier. */
const resolveSig2Key = () => pq.publicKeyRaw;

const verifyIssuerTrust: VerifyIssuerTrust = async () => ({
  outcome: "valid_trusted",
  iss: "did:web:trial.example",
  iss_key: "ed25519:dummy",
  spki,
  matched_record: {
    iss: "did:web:trial.example",
    added_at: "2026-01-01T00:00:00Z",
    revoked_at: null,
    families: ["provenance"],
    profiles_pinned: null,
    notes: null,
  },
  reason: "valid_trusted",
});
const afterCutover: VerifyIssuerPqc = ({ receiptSigAlg }) =>
  receiptSigAlg === "ml-dsa-65" ? { ok: true } : { ok: false, reason: "issuer_pqc_mandatory:ml-dsa-65" };

const input: MintAprV2Input = {
  issuer: "did:web:trial.example",
  signingKey: { privateKey: ed.privateKey, kid: "trial-1" },
  subject: "sha256:" + "a".repeat(64),
  body: { kind: "ar.provenance.v1", events: [] } as unknown as MintAprV2Input["body"],
  anchor: {
    log: "https://verify.dekimu.com/apr/v1",
    leaf_index: 0,
    inclusion_proof: ["sha256:aabbcc"],
    tree_head_root: "sha256:deadbeef",
    tree_size: 1,
    log_time: "2026-05-19T00:00:00Z",
  },
};
const hybridInput: MintAprV2Input = { ...input, sig2: { mlDsa: toMlDsaSecret(pq) }, sigMinAlg: "ml-dsa-65" };

const check = async (e: Envelope, mandate = false) =>
  (await verifyReceipt(e, {
    resolveKey,
    resolveSig2Key,
    ...(mandate ? { verifyIssuerTrust, verifyIssuerPqc: afterCutover } : {}),
  })) as FamilyVerifyResult;

test("mints both signatures and passes after the cut-over", async () => {
  const e = await mintAprV2(hybridInput);
  assert.equal(e.sig2_alg, "ml-dsa-65");
  assert.equal(e.sig_min_alg, "ml-dsa-65");
  assert.ok(e.sig && e.sig2);
  assert.equal((await check(e, true)).signature_valid, true);
});

test("without sig2 the receipt is unchanged", async () => {
  const e = await mintAprV2(input);
  assert.equal("sig2" in e, false);
  assert.equal("sig_min_alg" in e, false);
  assert.equal((await check(e)).signature_valid, true);
});

test("each signature is required", async () => {
  const e = await mintAprV2(hybridInput);
  const other = await mintAprV2({ ...hybridInput, subject: "sha256:" + "b".repeat(64) });
  const { sig2: _dropped, ...stripped } = e;
  assert.equal((await check(stripped as Envelope)).reason, "sig_min_alg_unsatisfied:ml-dsa-65");
  assert.equal((await check({ ...e, sig2: other.sig2! })).signature_valid, false);
  assert.equal((await check({ ...e, sig: other.sig })).signature_valid, false);
});

test("a holder of the Ed25519 key alone cannot pass after the cut-over", async () => {
  const e = await mintAprV2(hybridInput);
  const { sig2: _s, sig2_alg: _a, sig2_key: _k, sig_min_alg: _m, ...classical } = e;
  const forged = await signEnvelope(classical as Envelope, keyObjectFromSeed(ed.privateKey).privateKey);
  // Valid per receipt: only the issuer mandate can refuse it.
  assert.equal((await check(forged)).signature_valid, true);
  assert.equal((await check(forged, true)).reason, "issuer_pqc_mandatory:ml-dsa-65");
});
