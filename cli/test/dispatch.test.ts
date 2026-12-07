/**
 * Claim-type dispatch + verifyAnchor round-trip tests.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  verifyAnchor,
  supportedClaimTypes,
} from "../src/dispatch.ts";
import { CLAIM_TYPES, signEnvelope, keyObjectFromSeed } from "@dekimuhq/anchors-envelope";
import type { Envelope } from "@dekimuhq/anchors-envelope";
import { selfCertifyingResolveKey } from "../src/resolve-key.ts";
import { mintAsrReceipt } from "./_helpers.ts";

const opts = { resolveKey: selfCertifyingResolveKey };

test("supportedClaimTypes: exactly the envelope's CLAIM_TYPES", () => {
  // The envelope tuple is the source of truth: a type it knows and the CLI
  // cannot route is a receipt a third party cannot verify.
  assert.deepEqual(supportedClaimTypes(), [...CLAIM_TYPES].sort());
});

test("supportedClaimTypes: sorted, no duplicates", () => {
  const list = supportedClaimTypes();
  assert.deepEqual(list, [...list].sort());
  assert.equal(list.length, new Set(list).size);
});

test("verifyAnchor: missing claim_type -> dispatch reason", async () => {
  const out = await verifyAnchor({ foo: 1 }, opts);
  assert.equal(out.ok, false);
  assert.equal(out.reason, "missing_claim_type");
  assert.equal(out.result, null);
});

test("verifyAnchor: unknown claim_type -> dispatch reason", async () => {
  const out = await verifyAnchor({ claim_type: "ar.nonsense.v9" }, opts);
  assert.equal(out.ok, false);
  assert.equal(out.reason, "unknown_claim_type");
  assert.equal(out.claim_type, "ar.nonsense.v9");
  assert.equal(out.family, null);
});

test("verifyAnchor: non-object receipt -> missing_claim_type", async () => {
  assert.equal((await verifyAnchor(null, opts)).reason, "missing_claim_type");
  assert.equal((await verifyAnchor("string", opts)).reason, "missing_claim_type");
});

test("verifyAnchor: valid minted ASR receipt verifies (self-certifying)", async () => {
  const receipt = await mintAsrReceipt();
  const out = await verifyAnchor(receipt, opts);
  assert.equal(out.ok, true, `unexpected: ${out.result?.reason}`);
  assert.equal(out.family, "ASR");
  assert.equal(out.claim_type, "ar.subject_rights.v1");
  assert.equal(out.result?.signature_valid, true);
});

test("verifyAnchor: tampered receipt fails signature", async () => {
  const receipt = await mintAsrReceipt();
  const tampered = { ...receipt, subject: "sha256:" + "f".repeat(64) };
  const out = await verifyAnchor(tampered, opts);
  assert.equal(out.ok, false);
  assert.equal(out.family, "ASR");
});

test("verifyAnchor: unresolvable issuer key fails (issuer unknown)", async () => {
  const receipt = await mintAsrReceipt();
  // Strip iss_key so the self-certifying resolver returns null.
  const noKey = { ...receipt, iss_key: undefined };
  const out = await verifyAnchor(noKey, { resolveKey: selfCertifyingResolveKey });
  assert.equal(out.ok, false);
});

// Some screening rules (kind, prev, policy binding) live in the package's
// `verifyReceipt`, not in its manifest. The CLI must apply them.
const SCREENING = {
  "v": 2,
  "claim_type": "ar.screening.v1",
  "iss": "did:web:example.com",
  "subject": null,
  "iat": "2026-05-25T00:00:00Z",
  "iat_ms": 1779667200000,
  "exp": null,
  "prev": null,
  "body": {
    "profile": "screening.list",
    "screen_id": "01J5FAKE000000000000000002",
    "list": {
      "id": "eu-fsf",
      "file_name": "20260523-FULL-EXAMPLE.xml",
      "file_date": "2026-05-23T00:00:00.000Z",
      "file_sha256": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "parsed_sha256": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "entry_count": 10,
      "fetched_at": "2026-05-24T03:00:00.000Z"
    },
    "matcher": {
      "name": "@example/matcher",
      "version": "0.2.0",
      "threshold": 0.85
    },
    "subject_commit": "sha256:0b9fe3d2f30b360ae445d011488600ed0271703f3b1db394dbeef01d6be21f82",
    "result": "none_at_threshold",
    "candidates": [],
    "trigger": "manual",
    "screened_at": "2026-05-24T23:59:00.000Z",
    "field_root": "sha256:e8b38c8c6642b490ec9df964a15fd64903ef05c02c43a2e35d55d8041e0d790d"
  },
  "policy_uri": null,
  "policy_hash": "sha256:8ace92c6c6b8e1e54d4378e36b8dadcbacc6b2753897a9e8c52e459ce29e8075",
  "policy_version": null,
  "tsa": null,
  "credentialStatus": null,
  "countersig": null,
  "kind": "decision",
  "cause": null,
  "predicate": null,
  "id": "01J5CONFORMANCE00000000108",
  "anchor": {
    "log": "https://verify.dekimu.com/test/v1",
    "leaf_index": 0,
    "inclusion_proof": [],
    "tree_head_root": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "tree_size": 1,
    "log_time": "2026-05-25T00:00:00Z"
  }
};

async function signScreening(patch: Record<string, unknown>) {
  const { privateKey, issKey } = keyObjectFromSeed(new Uint8Array(32).fill(0xaa));
  return signEnvelope({ ...SCREENING, ...patch, iss_key: issKey, sig: "" } as unknown as Envelope, privateKey);
}

test("verifyAnchor: a conforming screening receipt verifies", async () => {
  assert.equal((await verifyAnchor(await signScreening({}), opts)).ok, true);
});

test("verifyAnchor: screening receipt with kind=observation is refused", async () => {
  const out = await verifyAnchor(await signScreening({ kind: "observation" }), opts);
  assert.equal(out.ok, false);
  assert.equal((out.result as { reason?: string }).reason, "screening.kind.not_decision");
});
