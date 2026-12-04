/**
 * RFC 8785-lite canonical JSON.
 *
 * Self-contained copy for @dekimuhq/anchors-envelope — this package is upstream
 * of apr-verifier in the build graph and must not import from member packages.
 * apr-verifier keeps its own copy for v=1 backward-compat. Both implementations
 * produce byte-equal output since RFC 8785 is fully deterministic.
 *
 * Source of truth: anchors/apr/apr-verifier/src/canonicalize.ts
 *
 * Rules:
 *  - object keys sorted by UTF-16 code unit
 *  - no whitespace
 *  - numbers via Number.toString
 *  - strings UTF-8, NFC-normalised
 *  - rejects NaN, Infinity, undefined, functions, symbols, bigint
 *  - rejects circular references
 *  - rejects an own `__proto__` key and keys that collide after NFC (both
 *    used to drop a member silently; GHSA-7fmr-ffc2-3x9c)
 *  - drops object members whose value is undefined? — no: throws, per spec
 */

function sortValue(value: unknown, seen: WeakSet<object>): unknown {
  if (value === null) return null;
  if (typeof value === "boolean") return value;
  if (typeof value === "string") return value.normalize("NFC");
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("canonicalize: non-finite number");
    }
    return value;
  }
  if (typeof value === "bigint") {
    throw new Error("canonicalize: bigint not supported");
  }
  if (typeof value === "undefined") {
    throw new Error("canonicalize: undefined not supported");
  }
  if (typeof value === "function" || typeof value === "symbol") {
    throw new Error(`canonicalize: ${typeof value} not supported`);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) throw new Error("canonicalize: circular reference");
    seen.add(value);
    const result = value.map((v) => sortValue(v, seen));
    seen.delete(value);
    return result;
  }
  if (typeof value === "object") {
    if (seen.has(value)) throw new Error("canonicalize: circular reference");
    seen.add(value);
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const out: Record<string, unknown> = {};
    const nfcKeys = new Set<string>();
    for (const k of keys) {
      const v = obj[k];
      if (v === undefined) {
        throw new Error(`canonicalize: undefined value at key "${k}"`);
      }
      // GHSA-7fmr-ffc2-3x9c: these two shapes used to vanish from the output (the
      // `__proto__` setter; a later NFC twin overwriting an earlier one), so a
      // signature did not cover them. Refuse; never serialize them, so no
      // previously valid output changes bytes.
      if (k === "__proto__") {
        throw new Error('canonicalize: reserved key "__proto__" not supported');
      }
      const nk = k.normalize("NFC");
      if (nfcKeys.has(nk)) {
        throw new Error(`canonicalize: keys collide after NFC normalization ("${nk}")`);
      }
      nfcKeys.add(nk);
      out[nk] = sortValue(v, seen);
    }
    seen.delete(value);
    return out;
  }
  throw new Error(`canonicalize: unsupported type ${typeof value}`);
}

export function canonicalize(value: unknown): string {
  const sorted = sortValue(value, new WeakSet<object>());
  return JSON.stringify(sorted);
}
