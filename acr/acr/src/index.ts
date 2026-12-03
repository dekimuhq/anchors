/**
 * `@dekimuhq/acr` — verifier for Anchored Consent Receipts (ACR) v1 (root export of the consolidated family package).
 */

export { acrFamily } from "./family.ts";
export { canonicalize, base64UrlEncode, base64UrlDecode } from "./canonicalize.ts";
export { commit, verifyCommitment, randomSalt } from "./commit.ts";

export type {
  AcrKind,
  AcrProfile,
  AcrAnchor,
  ACRReceipt,
  FieldDisclosure,
  DisclosureProof,
} from "./types.ts";

export { buildTree, inclusionProof, verifyInclusion } from "./merkle.ts";
export type { MerkleTree } from "./merkle.ts";

export { verifyReceiptSignature } from "./verify.ts";

export { hashReceipt, resolveChainState } from "./chain.ts";
export type { ChainStatus, ChainState } from "./chain.ts";

export { verifyDisclosureProof } from "./disclose.ts";

// ── v=2 envelope types (re-exported from factory) ────────────────────────────

export type {
  FamilyVerifyResult as EnvelopeVerifyResult,
  FamilyVerifyOptions as EnvelopeVerifyOptions,
} from "@dekimuhq/anchors-envelope";

// ── v=2 envelope dispatch ─────────────────────────────────────────────────────

import { acrFamily } from "./family.ts";
import { verifyReceiptSignature } from "./verify.ts";
import type { FamilyVerifyResult, FamilyVerifyOptions } from "@dekimuhq/anchors-envelope";
import type { ACRReceipt } from "./types.ts";
import { base64UrlDecode } from "./canonicalize.ts";

/**
 * v=1 receipts carry their own `iss_key`, so a bare signature check proves only
 * self-consistency. Honour the caller's trust inputs the way the v=2 pipeline
 * does: the key must come from `resolveKey` and equal the receipt's `iss_key`,
 * and a supplied `verifyIssuerTrust` must not report revoked/invalid. Without a
 * resolver the call fails closed (audit C-4).
 */
async function v1TrustGate(
  obj: Record<string, unknown>,
  opts: Partial<FamilyVerifyOptions> | undefined,
): Promise<{ envelope_version: 1; signature_valid: false; reason: string; trust_outcome: "invalid_key_doc" } | null> {
  const fail = (reason: string) => ({
    envelope_version: 1 as const,
    signature_valid: false as const,
    reason,
    trust_outcome: "invalid_key_doc" as const,
  });
  if (typeof opts?.resolveKey !== "function") return fail("v1_requires_key_resolver");
  let pub: Uint8Array | null | undefined;
  try {
    pub = await opts.resolveKey(obj);
  } catch {
    return fail("v1_resolve_key_threw");
  }
  if (!pub) return fail("no_key_resolver");
  const issKey = obj.iss_key;
  if (typeof issKey !== "string" || !issKey.startsWith("ed25519:")) return fail("v1_iss_key_invalid");
  let own: Uint8Array;
  try {
    own = base64UrlDecode(issKey.slice("ed25519:".length));
  } catch {
    return fail("v1_iss_key_invalid");
  }
  // A 44-byte key is SPKI: the 12 stripped bytes must be the Ed25519 prefix.
  if (pub.length === 44 && Buffer.from(pub.subarray(0, 12)).toString("hex") !== "302a300506032b6570032100") {
    return fail("v1_iss_key_mismatch");
  }
  const raw = pub.length === 44 ? pub.subarray(12) : pub;
  if (raw.length !== 32 || own.length !== 32 || !Buffer.from(raw).equals(Buffer.from(own))) {
    return fail("v1_iss_key_mismatch");
  }
  if (opts.verifyIssuerTrust !== undefined) {
    try {
      const t = await opts.verifyIssuerTrust(obj);
      if (t.outcome === "valid_revoked") return fail("issuer_revoked");
      if (t.outcome === "invalid_key_doc") return fail(`did_web_invalid_key_doc:${t.reason}`);
      if (t.outcome === "invalid_signature") return fail(`did_web_invalid_signature:${t.reason}`);
    } catch {
      return fail("verify_issuer_trust_threw");
    }
  }
  return null;
}

type VerifyReceiptResult =
  | FamilyVerifyResult
  | { envelope_version: 1 | "unknown"; signature_valid: boolean; reason?: string };

/**
 * Top-level receipt verifier. Dispatches to the v=1 legacy verifier or the
 * v=2 factory verifier based on the `v` field. Fail-closed on any unknown
 * envelope version or malformed input.
 *
 * v=1 receipts need `opts.resolveKey` (and honour `opts.verifyIssuerTrust`);
 * without a resolver the call fails closed with "v1_requires_key_resolver".
 */
export async function verifyReceipt(
  receipt: unknown,
  opts?: Partial<FamilyVerifyOptions>,
): Promise<VerifyReceiptResult> {
  if (typeof receipt !== "object" || receipt === null) {
    return { envelope_version: "unknown", signature_valid: false, reason: "schema_invalid" };
  }
  const obj = receipt as Record<string, unknown>;
  const v = obj.v;
  if (v === undefined || v === 1) {
    const refused = await v1TrustGate(obj, opts);
    if (refused) return refused;
    try {
      const ok = verifyReceiptSignature(obj as unknown as ACRReceipt);
      return { envelope_version: 1, signature_valid: ok };
    } catch {
      return { envelope_version: 1, signature_valid: false, reason: "v1_verify_threw" };
    }
  }
  if (v === 2) {
    return acrFamily.verifyReceipt(obj, {
      ...opts,
      resolveKey: opts?.resolveKey ?? (() => undefined),
    } as FamilyVerifyOptions);
  }
  return {
    envelope_version: "unknown",
    signature_valid: false,
    reason: "unsupported_envelope_version",
  };
}
