/**
 * `TrustedIssuersSourceFromList` — concrete `TrustedIssuersSource`
 * implementation backed by a verified `ar.trusted_issuers.v1` document.
 *
 * Per master plan §2.4: callers verify the list first
 * (`verifyTrustedIssuersList`), then pass the verified doc here. This builder
 * returns a copy of each record with the list's `valid_until` as
 * `list_valid_until`. After that time, a record that is not revoked is returned
 * only to a caller that passes `expiryAware` and checks the expiry itself, as
 * `verifyIssuerKey` does.
 *
 * Revocation semantics (per `did-web-resolver/src/trust-source.ts`): records
 * with `revoked_at` set are returned (NOT filtered out) so the caller can
 * distinguish "never on allowlist" (null) from "previously on allowlist, now
 * revoked" (record with `revoked_at` set). `verifyIssuerKey` maps the latter
 * to `valid_revoked`.
 */

import type {
  TrustedIssuerRecord,
  TrustedIssuersSource,
} from "@dekimuhq/did-web-resolver";
import type { TrustedIssuerListV1 } from "./types.ts";

export function TrustedIssuersSourceFromList(
  list: TrustedIssuerListV1,
): TrustedIssuersSource {
  // A duplicated `iss` must not undo a revocation: the earliest revoked entry wins.
  const index = new Map<string, TrustedIssuerRecord>();
  for (const next of list.issuers) {
    const kept = index.get(next.iss);
    if (
      kept !== undefined &&
      kept.revoked_at !== null &&
      (next.revoked_at === null || Date.parse(kept.revoked_at) <= Date.parse(next.revoked_at))
    ) {
      continue;
    }
    index.set(next.iss, next);
  }
  const validUntil = Date.parse(list.valid_until);
  return {
    lookup(iss, now, options): TrustedIssuerRecord | null {
      const record = index.get(iss);
      if (record === undefined) return null;
      const revoked =
        record.revoked_at !== null && !(Date.parse(record.revoked_at) > now.getTime());
      if (!revoked && options?.expiryAware !== true && !(now.getTime() <= validUntil)) {
        return null;
      }
      // A copy: the list itself is hashed to check the next version's link.
      return { ...record, list_valid_until: list.valid_until };
    },
  };
}
