/**
 * Spec-conforming ACR and ARR v=2 bodies for tests and vector generation.
 * `extra` members are spread in first, so they never enter a computed root
 * unless the spec's root covers them.
 */

import { createHash } from "node:crypto";
import { canonicalize } from "../envelope/src/index.ts";
import { buildTree } from "../acr/acr/src/merkle.ts";

const h = (c: string): string => "sha256:" + c.repeat(64);

export function acrBody(extra: Record<string, unknown> = {}): Record<string, unknown> {
  const body: Record<string, unknown> = {
    profile: "gdpr.art7",
    sub_commit: h("c"),
    purposes: [h("e")],
    lawful_basis: "6(1)(a)",
    policy_hash: h("d"),
    granted_at: "2026-05-25T00:00:00Z",
    qts_attestation_hash: null,
    ...extra,
  };
  body.field_root = buildTree([
    body.sub_commit as string,
    ...(body.purposes as string[]),
    body.policy_hash as string,
  ]).root;
  return body;
}

const ARR_SHARED = [
  "profile", "target_kind", "salt_epoch", "policy_hash", "policy_uri",
  "policy_version", "trigger", "trigger_receipt", "event_at", "granted_at",
  "effective_until",
];

export function arrBody(
  claimType = "ar.erasure.v1",
  extra: Record<string, unknown> = {},
): Record<string, unknown> {
  const batch = claimType === "ar.batch.v1";
  const body: Record<string, unknown> = {
    profile: "gdpr.art17",
    target_kind: "subject",
    salt_epoch: "2026-05",
    policy_hash: h("1"),
    policy_uri: "https://example.com/retention-policy",
    policy_version: "2.0.0",
    trigger: "scheduled",
    trigger_receipt: null,
    event_at: "2026-05-25T00:00:00Z",
    granted_at: "2026-05-25T00:00:00Z",
    effective_until: claimType === "ar.archive.v1" ? "2031-05-25T00:00:00Z" : null,
    ...(batch
      ? {
          batch_event_kind: "ar.expiry.v1",
          target_root: h("a"),
          target_count: 2,
          state_snapshot_root: h("b"),
        }
      : {
          target_commit: h("a"),
          state_snapshot: {
            retention_status: "erased",
            current_policy_hash: h("1"),
            hold_active: false,
            hold_reason_commit: null,
            anonymized: false,
            archived: false,
          },
        }),
    qts_attestation_hash: null,
    ...extra,
  };
  const members = batch
    ? [...ARR_SHARED, "batch_event_kind", "target_root", "target_count", "state_snapshot_root"]
    : [...ARR_SHARED, "target_commit"];
  const fields: Record<string, unknown> = { kind: claimType };
  for (const m of members) fields[m] = body[m];
  body.field_root =
    "sha256:" +
    createHash("sha256")
      .update(Buffer.from([0x00]))
      .update(canonicalize(fields), "utf8")
      .digest("hex");
  return body;
}
