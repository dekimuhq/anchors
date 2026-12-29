/**
 * ABR body schema for the family manifest: `verifyAbrBody`, so that
 * `verifyReceipt` and `mintV2` refuse a body the spec does not allow.
 */

import type { BodyValidator } from "@dekimuhq/anchors-envelope/issuer";
import type { AbrBody } from "./types.ts";
import { verifyAbrBody } from "./verify-single.ts";

export const abrBodyValidator: BodyValidator<AbrBody> = {
  validate(body) {
    const r = verifyAbrBody(body);
    return r.valid && r.body
      ? { ok: true, value: r.body }
      : { ok: false, reason: r.errors.join(",") };
  },
};
