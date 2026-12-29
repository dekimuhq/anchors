/**
 * ACR v=2 body rules (anchors-spec acr/v1.md §3), run by `verifyReceipt` and
 * the mint path. Extra members are allowed. Per-profile `lawful_basis` rules
 * are issuer rules (§4.1) and are not applied here.
 */

import type { BodyValidator } from "@dekimuhq/anchors-envelope";
import type { AcrProfile } from "@dekimuhq/acr-profiles/body-types";
import { buildTree } from "./merkle.ts";
import type { ACRReceipt } from "./types.ts";

// Keyed by the union so a new profile cannot be left out.
const PROFILES: Record<AcrProfile, true> = {
  "gdpr.art7": true,
  "aiact.art14": true,
  "hipaa.auth": true,
  "kyc.consent": true,
  "mifid2.suit": true,
  "esig.accept": true,
  "gdpr.train": true,
};
const HASH = /^sha256:[0-9a-f]{64}$/;
const GRANTED_AT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;

const isHash = (v: unknown): v is string => typeof v === "string" && HASH.test(v);

function bodyErrors(b: Record<string, unknown>): string[] {
  const errors: string[] = [];
  if (typeof b.profile !== "string" || !Object.hasOwn(PROFILES, b.profile)) {
    errors.push("profile.unregistered");
  }
  if (!isHash(b.sub_commit)) errors.push("sub_commit.invalid");
  const purposes = b.purposes;
  if (!Array.isArray(purposes) || purposes.length === 0 || !purposes.every(isHash)) {
    errors.push("purposes.invalid");
  }
  if (typeof b.lawful_basis !== "string") errors.push("lawful_basis.invalid");
  if (!isHash(b.policy_hash)) errors.push("policy_hash.invalid");
  if (
    typeof b.granted_at !== "string" ||
    !GRANTED_AT.test(b.granted_at) ||
    Number.isNaN(Date.parse(b.granted_at))
  ) {
    errors.push("granted_at.invalid");
  }
  // Absent on receipts signed before 2026-05-22; treated as null.
  if (b.qts_attestation_hash != null && typeof b.qts_attestation_hash !== "string") {
    errors.push("qts_attestation_hash.invalid");
  }
  if (errors.length > 0) return errors;

  // §3.2: field_root binds the commitments above.
  const { root } = buildTree([
    b.sub_commit as string,
    ...(purposes as string[]),
    b.policy_hash as string,
  ]);
  return b.field_root === root ? [] : ["field_root.mismatch"];
}

export const acrBodyValidator: BodyValidator<ACRReceipt> = {
  validate(body) {
    if (typeof body !== "object" || body === null || Array.isArray(body)) {
      return { ok: false, reason: "body.not_object" };
    }
    const errors = bodyErrors(body as Record<string, unknown>);
    return errors.length === 0
      ? { ok: true, value: body as ACRReceipt }
      : { ok: false, reason: errors.join(",") };
  },
};
