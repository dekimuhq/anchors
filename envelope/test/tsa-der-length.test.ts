import { test } from "node:test";
import assert from "node:assert/strict";
import { readInteger, readTLV } from "../src/tsa/asn1.ts";

const hex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "hex"));

test("a four-octet length never comes out negative", () => {
  for (const s of ["3084fffffffa", "308480000000", "3084ffffffff"]) {
    assert.throws(() => readTLV(hex(s), 0), /exceeds buffer/, s);
  }
});

test("missing length octets are refused", () => {
  assert.throws(() => readTLV(hex("3084ff"), 0), /read past end/);
});

test("ordinary long-form lengths still read", () => {
  const buf = new Uint8Array(4 + 300);
  buf.set([0x04, 0x82, 0x01, 0x2c]);
  assert.deepEqual(readTLV(buf, 0), { tag: 4, length: 300, contentStart: 4 });
});

test("an oversized INTEGER is refused", () => {
  const buf = new Uint8Array(3 + 200);
  buf.set([0x02, 0x81, 200]);
  assert.throws(() => readInteger(buf, 0), /too long/);
});
