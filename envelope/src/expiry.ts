/** Receipt expiry (`exp`), shared by every verify path. */

/** ISO 8601 date-time with an explicit zone; anything else reads per machine. */
const ISO_WITH_ZONE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;

export function parseExp(exp: unknown): number {
  return typeof exp === "string" && ISO_WITH_ZONE.test(exp) ? Date.parse(exp) : NaN;
}

/**
 * An absent `exp` never expires. A present one that cannot be read, or an
 * invalid verification instant, reads as expired: nothing shows the receipt is
 * still inside its window.
 */
export function isExpired(exp: unknown, at: Date): boolean {
  if (exp === null || exp === undefined) return false;
  return !(parseExp(exp) >= at.getTime());
}
