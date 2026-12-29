/**
 * AIR body schema for the family manifest: `verifyAirBody`, so that
 * `verifyReceipt` and `mintV2` refuse a body the spec does not allow.
 */

import type { BodyValidator } from "@dekimuhq/anchors-envelope/issuer";
import type { AirBody } from "./types.ts";
import { verifyAirBody } from "./verify-single.ts";

export const airBodyValidator: BodyValidator<AirBody> = {
  validate(body) {
    const r = verifyAirBody(body);
    return r.valid && r.body
      ? { ok: true, value: r.body }
      : { ok: false, reason: r.errors.join(",") };
  },
};
