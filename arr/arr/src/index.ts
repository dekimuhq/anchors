export * from "./types.ts";
export { arrFamily } from "./family.ts";
export * from "./crypto-reexports.ts";
export * from "./verify-single.ts";
export * from "./chain.ts";
export * from "./verify-batch.ts";
export * from "./disclose-batch.ts";
export * from "./trigger.ts";
export * from "./window.ts";
export * from "./tsa-mandate.ts";

// ── v=2 envelope types (re-exported from factory) ────────────────────────────

export type {
  FamilyVerifyResult as EnvelopeVerifyResult,
  FamilyVerifyOptions as EnvelopeVerifyOptions,
} from "@dekimuhq/anchors-envelope";

// ── v=2 envelope dispatch ─────────────────────────────────────────────────────

import { arrFamily } from "./family.ts";
import { verifySingleReceipt, type VerifySingleOptions } from "./verify-single.ts";
import { applyArrTsaMandate, type ArrTsaMandateTarget } from "./tsa-mandate.ts";
import type { FamilyVerifyResult, FamilyVerifyOptions } from "@dekimuhq/anchors-envelope";
import type { ARRReceipt } from "./types.ts";
import { base64UrlDecode } from "./crypto-reexports.ts";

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

interface VerifyReceiptOptions extends Partial<FamilyVerifyOptions> {
  v1Opts?: VerifySingleOptions;
}

type VerifyReceiptResult =
  | FamilyVerifyResult
  | { envelope_version: 1 | "unknown"; signature_valid: boolean; reason?: string };

/**
 * Top-level receipt verifier. Dispatches to the v=1 legacy verifier or the
 * v=2 factory verifier based on the `v` field. Fail-closed on any unknown
 * envelope version or malformed input.
 *
 * Note: v=1 ARR receipts require `opts.v1Opts.anchorInclusionTime`. Without it
 * the call fails closed with reason "v1_requires_anchor_inclusion_time".
 * v=1 also needs `opts.resolveKey` (and honours `opts.verifyIssuerTrust`);
 * without a resolver it fails closed with "v1_requires_key_resolver".
 */
export async function verifyReceipt(
  receipt: unknown,
  opts?: VerifyReceiptOptions,
): Promise<VerifyReceiptResult> {
  if (typeof receipt !== "object" || receipt === null) {
    return { envelope_version: "unknown", signature_valid: false, reason: "schema_invalid" };
  }
  const obj = receipt as Record<string, unknown>;
  const v = obj.v;
  if (v === undefined || v === 1) {
    if (!opts?.v1Opts?.anchorInclusionTime) {
      return {
        envelope_version: 1,
        signature_valid: false,
        reason: "v1_requires_anchor_inclusion_time",
      };
    }
    const refused = await v1TrustGate(obj, opts);
    if (refused) return refused;
    try {
      const result = verifySingleReceipt(obj as unknown as ARRReceipt, opts.v1Opts);
      return { envelope_version: 1, signature_valid: result.valid };
    } catch {
      return { envelope_version: 1, signature_valid: false, reason: "v1_verify_threw" };
    }
  }
  if (v === 2) {
    const { v1Opts: _, ...rest } = opts ?? {};
    const out = await arrFamily.verifyReceipt(obj, {
      ...rest,
      resolveKey: rest.resolveKey ?? (() => undefined),
    } as FamilyVerifyOptions);

    // Per-event TSA mandate (FAMILY-CONSISTENCY §2): ARR's MANDATORY case
    // (erasure-finalized profile) is profile-keyed and handled by the factory
    // above; every other ARR event is RECOMMENDED, so upgrade an otherwise-valid
    // tsa_absent result to tsa_recommended. Mirrors ABR/AIR.
    const r = out as unknown as Record<string, unknown>;
    if (r.signature_valid && r.tsa_state === "tsa_absent") {
      applyArrTsaMandate(r as unknown as ArrTsaMandateTarget);
    }
    return out;
  }
  return {
    envelope_version: "unknown",
    signature_valid: false,
    reason: "unsupported_envelope_version",
  };
}
