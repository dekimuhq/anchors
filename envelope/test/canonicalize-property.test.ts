/**
 * Property-based tests for JCS canonicalization (RFC 8785).
 *
 * Uses a lightweight hand-rolled runner (no external dependencies) that
 * generates random inputs and asserts invariants over N trials.
 */

import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import { canonicalize } from "../src/canonicalize.ts";

// ---------------------------------------------------------------------------
// Minimal property-test helpers
// ---------------------------------------------------------------------------

// Key pool: array-index keys and their near-misses, non-ASCII (all already NFC),
// an astral character (sorts by UTF-16 code unit, not code point) and plain letters.
// Keys here are all NFC; non-NFC keys are out of scope for this file.
const KEY_POOL = [
  "0", "1", "9", "10", "100", "4294967294", "4294967295", "01", "-1", "1.5", "",
  "a", "b", "Z", "_", "-", "\u00E9", "\u00F1", "\u03A9", "\u017C", "\u4E2D", "\u{1F600}", "\uFF21",
];

function pick(): string {
  return KEY_POOL[Math.floor(Math.random() * KEY_POOL.length)]!;
}

function randomString(): string {
  return Math.random() < 0.7 ? pick() : pick() + pick() + pick();
}

function randomScalar(): unknown {
  const r = Math.random();
  if (r < 0.25) return Math.floor(Math.random() * 10000);
  if (r < 0.5) return randomString();
  if (r < 0.75) return Math.random() < 0.5;
  return null;
}

function randomValue(depth: number): unknown {
  const r = Math.random();
  if (depth > 0 && r < 0.15) return randomObject(depth - 1);
  if (depth > 0 && r < 0.25) return [randomValue(depth - 1), randomValue(depth - 1)];
  // NFD input: string values come out NFC.
  if (r < 0.3) return "e\u0301";
  return randomScalar();
}

function randomObject(depth = 2): Record<string, unknown> {
  const obj: Record<string, unknown> = {};
  const n = 1 + Math.floor(Math.random() * 8);
  for (let i = 0; i < n; i++) obj[randomString()] = randomValue(depth);
  return obj;
}

// The current profile, written independently of the implementation: array-index
// keys first in numeric order, then UTF-16 code-unit order; strings NFC.
const isIndexKey = (k: string): boolean =>
  /^(0|[1-9][0-9]*)$/.test(k) && Number(k) <= 4294967294;

function reference(value: unknown): string {
  if (typeof value === "string") return JSON.stringify(value.normalize("NFC"));
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(reference).join(",")}]`;
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj);
  const ordered = [
    ...keys.filter(isIndexKey).sort((x, y) => Number(x) - Number(y)),
    ...keys.filter((k) => !isIndexKey(k)).sort(),
  ];
  return `{${ordered.map((k) => `${JSON.stringify(k)}:${reference(obj[k])}`).join(",")}}`;
}

function reversed(value: unknown): unknown {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(reversed);
  return Object.fromEntries(
    Object.entries(value).reverse().map(([k, v]) => [k, reversed(v)]),
  );
}

function forAll<T>(
  label: string,
  runs: number,
  gen: () => T,
  check: (value: T) => void,
): void {
  for (let i = 0; i < runs; i++) {
    const value = gen();
    try {
      check(value);
    } catch (err) {
      throw new Error(
        `Property "${label}" failed on run ${i + 1}:\n  input: ${JSON.stringify(value)}\n  error: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

describe("JCS canonicalize property-based tests", () => {
  it("idempotence: canonicalize(parse(canonicalize(x))) === canonicalize(x) (500 runs)", () => {
    forAll("idempotence", 500, () => randomObject(), (obj) => {
      const first = canonicalize(obj);
      assert.equal(canonicalize(JSON.parse(first)), first);
    });
  });

  it("matches the profile: index keys first, then UTF-16 order (500 runs)", () => {
    forAll("profile", 500, () => randomObject(), (obj) => {
      assert.equal(canonicalize(obj), reference(obj));
    });
  });

  it("insertion order does not change the bytes (200 runs)", () => {
    forAll("insertion order", 200, () => randomObject(), (obj) => {
      assert.equal(canonicalize(reversed(obj)), canonicalize(obj));
    });
  });

  // Index keys sort first, numerically (this profile's order); all others by
  // UTF-16 code unit, as in RFC 8785. Changing either breaks existing signatures.
  it("pins index-key order and code-unit order", () => {
    assert.equal(
      canonicalize({ b: 1, "10": 2, "9": 3, "01": 4 }),
      '{"9":3,"10":2,"01":4,"b":1}',
    );
    assert.equal(
      canonicalize({ "\uFF21": 1, "\u{1F600}": 2 }),
      '{"\u{1F600}":2,"\uFF21":1}',
    );
  });

  it("NaN and Infinity are rejected", () => {
    assert.throws(() => canonicalize(NaN), /non-finite/);
    assert.throws(() => canonicalize(Infinity), /non-finite/);
    assert.throws(() => canonicalize(-Infinity), /non-finite/);
    assert.throws(() => canonicalize({ x: NaN }), /non-finite/);
    assert.throws(() => canonicalize({ x: Infinity }), /non-finite/);
  });

  it("circular references are rejected", () => {
    const obj: Record<string, unknown> = { a: 1 };
    obj["self"] = obj;
    assert.throws(() => canonicalize(obj), /circular/);

    const arr: unknown[] = [1, 2];
    arr.push(arr);
    assert.throws(() => canonicalize(arr), /circular/);
  });
});
