/**
 * `workspace.department-access-review` profile validator — ADR spec section 5.
 *
 * Hook: a workspace owner or admin (or a department's own admin) completes an
 * access review of one named department: they were shown a list of members
 * holding a level there and marked each row Keep or Remove. The record is one
 * point-in-time statement with three counts: `kept`, `removed`, `total`.
 *
 * WHAT THIS IS NOT. The issuer (the application's signing key) records that
 * one person completed a review of one department's access list at one time
 * and how many rows they kept and removed. The reviewer does not sign it. It
 * does NOT prove the list was complete (the rows shown are the rows counted), that the reviewer checked each row with care, that a removal
 * took effect (each removal has its own `workspace.department-access` record),
 * or anything about what a member can reach by other means. It is not
 * cryptographic separation and not a statement of compliance with any
 * regulation or standard. It also names no one who was kept or removed: the
 * counts are the whole content.
 *
 * PRIVACY. The body carries opaque ids only: the workspace, the reviewer and
 * the department key. It MUST NOT carry names or email addresses. The
 * validator enforces what a machine can: every id must match a restrictive
 * opaque-id shape (no `@`, no whitespace, no dots), and `scope.constraints` is
 * closed — any key outside the list below is rejected, so a name or a list of
 * reviewed members cannot ride along in `scope.constraints`. Envelope-level
 * free-text fields (`rationale_uri`, `policy_uri`) are outside this profile's
 * reach: issuers MUST NOT put personal data in them. `authorizing_credential`
 * is rejected here. A shape check is not a PII detector: issuers SHOULD use
 * random identifiers.
 *
 * SHAPE. Every record is a standalone `grant` event (`prev` is null), the same
 * shape as `workspace.department-access`: the ADR `revoke` / `narrow` bodies
 * cannot carry these fields, and a review grants nothing. The `agent.agent_id`
 * is the reviewer, the one party the record is about. Non-grant events are
 * rejected under this profile. `grant` is the ADR shape only: a receipt under
 * this profile conveys NO authority. It does not delegate or grant anything to
 * the reviewer, and a verifier MUST NOT read it as `department-access.review`
 * being held by anyone.
 *
 * v1 invariants enforced here:
 *   - `body.event` MUST be `grant`.
 *   - `body.delegable` MUST be `false`; `body.expiry` MUST be `null`.
 *   - `body.agent.agent_id` MUST be an opaque id and MUST equal
 *     `constraints.reviewer_id`; `agent_pubkey` and `agent_descriptor` MUST be
 *     `null` (a reviewer is a person, not a key holder or an AI agent).
 *   - `body.scope.actions` MUST be exactly `["department-access.review"]` and
 *     `body.scope.resources` exactly `["department:<department_key>"]`.
 *   - `body.scope.constraints` MUST contain exactly these keys, no others:
 *       `workspace_id`    opaque id
 *       `department_key`  lowercase slug, `^[a-z0-9]+(-[a-z0-9]+)*$`, <= 64
 *                         chars (an open set, not an enum)
 *       `reviewer_id`     opaque id of the person who completed the review;
 *                         never `system` (a review is a person's act)
 *       `reviewer_role`   `owner | admin | member` (`member` = a department
 *                         admin acting inside their department)
 *       `kept`            integer >= 0, rows left as they were
 *       `removed`         integer >= 0, rows set to `none` by the review
 *       `total`           integer >= 1, rows the reviewer was shown; MUST equal
 *                         `kept + removed` (a review of no rows is not recorded)
 *       `effective_at`    UTC timestamp `YYYY-MM-DDTHH:MM:SS(.fff)?Z`
 *   - Each count is at most 100000.
 *   - `body.authorizing_credential` MUST be absent or `null`.
 *
 * The envelope `subject` (a `sha256:` commit, required by the ADR family) is
 * outside the body and not checked here; issuers SHOULD derive it from the
 * workspace and department so a department's reviews can be listed together
 * without revealing either id.
 */

import type { AdrBody } from "./body.ts";
import { makeProfileAdapter } from "@dekimuhq/anchors-envelope/issuer";
import type { ProfileValidationResult } from "./types.ts";

export const WORKSPACE_DEPARTMENT_ACCESS_REVIEW_PROFILE_ID =
  "workspace.department-access-review" as const;

/** Opaque id: no `@`, no whitespace, no dots. Random identifiers fit. */
const OPAQUE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/;

/** Lowercase slug, hyphen-separated segments, at most 64 chars. */
const DEPARTMENT_KEY_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const DEPARTMENT_KEY_MAX = 64;

/** UTC instant, second or millisecond precision. */
const EFFECTIVE_AT_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?Z$/;

const REVIEWER_ROLES = ["owner", "admin", "member"] as const;

/** Upper bound on any count: a sanity cap, far above a real department. */
const COUNT_MAX = 100000;

/** The only keys `scope.constraints` may carry. */
const CONSTRAINT_KEYS = [
  "workspace_id",
  "department_key",
  "reviewer_id",
  "reviewer_role",
  "kept",
  "removed",
  "total",
  "effective_at",
] as const;

const P = WORKSPACE_DEPARTMENT_ACCESS_REVIEW_PROFILE_ID;

function isOpaqueId(v: unknown): v is string {
  return typeof v === "string" && OPAQUE_ID_RE.test(v);
}

function isCount(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= COUNT_MAX;
}

function isValidInstant(v: unknown): boolean {
  if (typeof v !== "string") return false;
  const m = EFFECTIVE_AT_RE.exec(v);
  if (!m) return false;
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number) as [
    number, number, number, number, number, number,
  ];
  if (mo < 1 || mo > 12 || h > 23 || mi > 59 || s > 59) return false;
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

export function validateWorkspaceDepartmentAccessReview(
  body: AdrBody,
): ProfileValidationResult {
  const errors: string[] = [];

  if (body.event !== "grant") {
    errors.push(`${P}.event_must_be_grant`);
    return { errors };
  }

  const b = body as unknown as Record<string, unknown>;

  if (b["delegable"] !== false) errors.push(`${P}.delegable_must_be_false`);
  if (b["expiry"] !== null) errors.push(`${P}.expiry_must_be_null`);

  if (b["authorizing_credential"] !== undefined && b["authorizing_credential"] !== null) {
    errors.push(`${P}.authorizing_credential_not_allowed`);
  }

  // The reviewer, identified only by an opaque id.
  const agent = b["agent"] as Record<string, unknown> | undefined;
  const agentId = agent?.["agent_id"];
  if (!isOpaqueId(agentId)) errors.push(`${P}.reviewer_agent_id_invalid`);
  if (agent?.["agent_pubkey"] !== null) {
    errors.push(`${P}.agent_pubkey_must_be_null`);
  }
  if (agent?.["agent_descriptor"] !== null) {
    errors.push(`${P}.agent_descriptor_must_be_null`);
  }

  const scope = b["scope"] as Record<string, unknown> | undefined;
  const c = scope?.["constraints"] as Record<string, unknown> | undefined;

  if (c === undefined || c === null || typeof c !== "object" || Array.isArray(c)) {
    errors.push(`${P}.constraints_missing`);
    return { errors };
  }

  // Closed key set: nothing outside the list (no names, no member lists).
  for (const k of Object.keys(c)) {
    if (!(CONSTRAINT_KEYS as readonly string[]).includes(k)) {
      errors.push(`${P}.constraints_unknown_key`);
      break;
    }
  }

  if (!isOpaqueId(c["workspace_id"])) errors.push(`${P}.workspace_id_invalid`);

  const department = c["department_key"];
  const departmentOk =
    typeof department === "string" &&
    department.length <= DEPARTMENT_KEY_MAX &&
    DEPARTMENT_KEY_RE.test(department);
  if (!departmentOk) errors.push(`${P}.department_key_invalid`);

  const reviewerId = c["reviewer_id"];
  if (!isOpaqueId(reviewerId)) {
    errors.push(`${P}.reviewer_id_invalid`);
  } else if (reviewerId === "system") {
    errors.push(`${P}.reviewer_must_be_a_person`);
  }
  if (isOpaqueId(agentId) && isOpaqueId(reviewerId) && agentId !== reviewerId) {
    errors.push(`${P}.reviewer_id_mismatch`);
  }

  if (
    typeof c["reviewer_role"] !== "string" ||
    !(REVIEWER_ROLES as readonly string[]).includes(c["reviewer_role"])
  ) {
    errors.push(`${P}.reviewer_role_invalid`);
  }

  const kept = c["kept"];
  const removed = c["removed"];
  const total = c["total"];
  if (!isCount(kept)) errors.push(`${P}.kept_invalid`);
  if (!isCount(removed)) errors.push(`${P}.removed_invalid`);
  if (!isCount(total)) errors.push(`${P}.total_invalid`);
  if (isCount(total) && total < 1) errors.push(`${P}.total_must_be_positive`);
  if (isCount(kept) && isCount(removed) && isCount(total) && kept + removed !== total) {
    errors.push(`${P}.counts_inconsistent`);
  }

  if (!isValidInstant(c["effective_at"])) errors.push(`${P}.effective_at_invalid`);

  // Actions / resources restate the constraints; they must agree.
  const actions = scope?.["actions"];
  if (
    !(Array.isArray(actions) && actions.length === 1 && actions[0] === "department-access.review")
  ) {
    errors.push(`${P}.actions_mismatch`);
  }
  const resources = scope?.["resources"];
  if (
    departmentOk &&
    !(
      Array.isArray(resources) &&
      resources.length === 1 &&
      resources[0] === `department:${department as string}`
    )
  ) {
    errors.push(`${P}.resources_mismatch`);
  }

  return { errors };
}

export const validateWorkspaceDepartmentAccessReviewProfile = makeProfileAdapter(
  WORKSPACE_DEPARTMENT_ACCESS_REVIEW_PROFILE_ID,
  (body) => validateWorkspaceDepartmentAccessReview(body as AdrBody),
);
