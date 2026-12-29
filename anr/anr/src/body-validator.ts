/**
 * ANR body schema for the family manifest: `verifyAnrBody`, so that
 * `verifyReceipt` and `mintV2` refuse a body the spec does not allow.
 */

import type { BodyValidator } from "@dekimuhq/anchors-envelope/issuer";
import type { AnrBody } from "./types.ts";
import { verifyAnrBody } from "./verify-single.ts";

export const anrBodyValidator: BodyValidator<AnrBody> = {
  validate(body) {
    const r = verifyAnrBody(body);
    return r.valid && r.body
      ? { ok: true, value: r.body }
      : { ok: false, reason: r.errors.join(",") };
  },
};
