/**
 * ARR v=2 body rules (anchors-spec arr/v1.md §3–§5), run by `verifyReceipt`
 * and the mint path. Extra body members are allowed, except inside
 * `profile_attributes`: the profile validators lay those over the receipt, so
 * an unlisted key could overwrite a checked member.
 */

import type { BodyValidator } from "@dekimuhq/anchors-envelope";
import type {
  ArrBatchEventKind,
  ArrProfile,
  ArrProfileAttributes,
  ArrRetentionStatus,
  ArrTargetKind,
  ArrTrigger,
} from "@dekimuhq/arr-profiles/body-types";
import { MAX_BATCH_TARGET_COUNT } from "./types.ts";
import type { AnyARRReceipt } from "./types.ts";

// Keyed by the unions so a new value cannot be left out.
const PROFILES: Record<ArrProfile, true> = {
  "gdpr.art17": true,
  "gdpr.art5e": true,
  "hipaa.retention": true,
  "kyc.retention": true,
  "sox.retention": true,
  "mifid2.retention": true,
  "aiact.art10": true,
};
const TARGET_KINDS: Record<ArrTargetKind, true> = { subject: true, artifact: true };
const TRIGGERS: Record<ArrTrigger, true> = {
  subject_request: true,
  scheduled: true,
  legal_order: true,
  regulator_order: true,
  operator: true,
};
const STATUSES: Record<ArrRetentionStatus, true> = {
  active: true,
  erased: true,
  expired: true,
  archived: true,
  anonymized: true,
  pseudonymized: true,
};
// §4: the v=2 batch events (hold has no batch form under its envelope type).
const BATCH_EVENTS: Partial<Record<ArrBatchEventKind, true>> = {
  "ar.erasure.v1": true,
  "ar.expiry.v1": true,
  "ar.anonymization.v1": true,
  "ar.archive.v1": true,
  "arr.hold_extension.v1": true,
  "arr.hold_release.v1": true,
  "arr.pseudonymization.v1": true,
};
const ATTRIBUTES: Record<keyof ArrProfileAttributes, "text" | "hash" | "date" | "list" | "class"> = {
  retention_basis_commit: "hash",
  original_collection_at: "date",
  record_origin_at: "date",
  covered_entity_commit: "hash",
  phi_categories: "list",
  customer_commit: "hash",
  relationship_end_at: "date",
  risk_profile_hash: "hash",
  audit_record_commit: "hash",
  fiscal_period: "text",
  trade_commit: "hash",
  instrument_commit: "hash",
  venue_commit: "hash",
  mifid_class: "class",
  model_commit: "hash",
  dataset_commit: "hash",
  conformity_assessment_at: "date",
};

const HASH = /^sha256:[0-9a-f]{64}$/;
const UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|\+00:00)$/;

type Body = Record<string, unknown>;

const isObject = (v: unknown): v is Body =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const isText = (v: unknown): boolean => typeof v === "string" && v.length > 0;
const isHash = (v: unknown): boolean => typeof v === "string" && HASH.test(v);
const isUtc = (v: unknown): boolean =>
  typeof v === "string" && UTC.test(v) && !Number.isNaN(Date.parse(v));
const isOneOf = (table: object, v: unknown): boolean =>
  typeof v === "string" && Object.hasOwn(table, v);

/** Members shared by the single-target and batch bodies. */
function sharedErrors(b: Body, errors: string[]): void {
  if (!isOneOf(PROFILES, b.profile)) errors.push("profile.unregistered");
  if (!isOneOf(TARGET_KINDS, b.target_kind)) errors.push("target_kind.invalid");
  if (!isText(b.salt_epoch)) errors.push("salt_epoch.invalid");
  if (!isHash(b.policy_hash)) errors.push("policy_hash.invalid");
  if (!isText(b.policy_uri)) errors.push("policy_uri.invalid");
  if (!isText(b.policy_version)) errors.push("policy_version.invalid");
  if (!isOneOf(TRIGGERS, b.trigger)) errors.push("trigger.invalid");
  if (b.trigger_receipt !== null && !isText(b.trigger_receipt)) {
    errors.push("trigger_receipt.invalid");
  }
  if (b.trigger === "subject_request" && b.trigger_receipt === null) {
    errors.push("trigger_receipt.required");
  }
  if (!isUtc(b.event_at)) errors.push("event_at.invalid");
  if (!isUtc(b.granted_at)) errors.push("granted_at.invalid");
  if (b.effective_until !== null && !isUtc(b.effective_until)) {
    errors.push("effective_until.invalid");
  }
  // Absent on receipts signed before 2026-05-22; treated as null.
  if (b.qts_attestation_hash != null && typeof b.qts_attestation_hash !== "string") {
    errors.push("qts_attestation_hash.invalid");
  }
  if (b.profile_attributes !== undefined) attributeErrors(b.profile_attributes, errors);
}

function attributeErrors(v: unknown, errors: string[]): void {
  if (!isObject(v)) {
    errors.push("profile_attributes.invalid");
    return;
  }
  for (const [key, value] of Object.entries(v)) {
    if (!Object.hasOwn(ATTRIBUTES, key)) {
      errors.push(`profile_attributes.unknown_key:${key}`);
      continue;
    }
    const kind = ATTRIBUTES[key as keyof ArrProfileAttributes];
    const ok =
      kind === "hash" ? isHash(value)
      : kind === "date" ? isUtc(value)
      : kind === "list" ? Array.isArray(value) && value.every((i) => typeof i === "string")
      : kind === "class" ? value === "equity" || value === "derivative" || value === "bond" || value === "other"
      : typeof value === "string";
    if (!ok) errors.push(`profile_attributes.${key}.invalid`);
  }
}

function snapshotErrors(v: unknown, errors: string[]): void {
  if (
    !isObject(v) ||
    !isOneOf(STATUSES, v.retention_status) ||
    !isHash(v.current_policy_hash) ||
    typeof v.hold_active !== "boolean" ||
    (v.hold_reason_commit !== null && typeof v.hold_reason_commit !== "string") ||
    typeof v.anonymized !== "boolean" ||
    typeof v.archived !== "boolean"
  ) {
    errors.push("state_snapshot.invalid");
  }
}

function bodyErrors(b: Body, claimType: string): string[] {
  const errors: string[] = [];
  const batch = claimType === "ar.batch.v1";
  sharedErrors(b, errors);
  if (batch) {
    if (!isOneOf(BATCH_EVENTS, b.batch_event_kind)) errors.push("batch_event_kind.invalid");
    if (!isHash(b.target_root)) errors.push("target_root.invalid");
    const n = b.target_count;
    if (typeof n !== "number" || !Number.isInteger(n) || n < 1 || n > MAX_BATCH_TARGET_COUNT) {
      errors.push("target_count.invalid");
    }
    if (!isHash(b.state_snapshot_root)) errors.push("state_snapshot_root.invalid");
  } else {
    if (!isHash(b.target_commit)) errors.push("target_commit.invalid");
    snapshotErrors(b.state_snapshot, errors);
    if (claimType === "ar.archive.v1" && b.effective_until === null) {
      errors.push("effective_until.required");
    }
  }
  // Not recomputed: a disclosable receipt carries a per-field tree root that
  // needs the holder's seed. The envelope signature covers the body either way.
  if (!isHash(b.field_root)) errors.push("field_root.invalid");
  return errors;
}

export const arrBodyValidator: BodyValidator<AnyARRReceipt> = {
  validate(body, ctx) {
    if (!isObject(body)) return { ok: false, reason: "body.not_object" };
    // Without the claim type the body shape is unknown: refuse.
    if (!ctx) return { ok: false, reason: "body.claim_type_unavailable" };
    const errors = bodyErrors(body, ctx.claim_type);
    return errors.length === 0
      ? { ok: true, value: body as unknown as AnyARRReceipt }
      : { ok: false, reason: errors.join(",") };
  },
};
