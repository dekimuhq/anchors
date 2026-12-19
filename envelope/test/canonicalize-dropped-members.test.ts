/**
 * GHSA-7fmr-ffc2-3x9c — canonicalize must never drop an object member.
 *
 * Before the fix two member shapes vanished from the canonical bytes while
 * staying in the parsed object a verifier hands to its caller:
 *   - an own `__proto__` key (JSON.parse creates one; `out["__proto__"] = v`
 *     hit the prototype setter instead of defining a member);
 *   - two keys equal after NFC (the later one overwrote the earlier).
 * A signature over the canonical bytes therefore did not cover them. Both
 * are now refused (thrown), never serialized, so no previously valid output
 * changes bytes.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { canonicalize } from "../src/canonicalize.ts";
import { signEnvelope, verifyEnvelopeSignature } from "../src/envelope.ts";
import type { Envelope } from "../src/envelope-types.ts";

const NFC_A = "Å"; // Å precomposed
const NFD_A = "Å"; // A + combining ring above

describe("canonicalize refuses members it cannot represent", () => {
  it("refuses an own __proto__ key at the top level", () => {
    assert.throws(() => canonicalize(JSON.parse('{"a":1,"__proto__":{"x":1}}')), /__proto__/);
  });

  it("refuses an own __proto__ key nested in an object inside an array", () => {
    assert.throws(() => canonicalize(JSON.parse('{"a":[{"b":{"__proto__":null}}]}')), /__proto__/);
  });

  it("refuses two keys that are equal after NFC (either order)", () => {
    assert.throws(() => canonicalize({ [NFC_A]: 1, [NFD_A]: 2 }), /NFC/);
    assert.throws(() => canonicalize({ [NFD_A]: 2, [NFC_A]: 1 }), /NFC/);
  });

  it("leaves bytes unchanged for inputs without those shapes", () => {
    // pinned outputs from the pre-fix implementation
    assert.equal(canonicalize({ b: 1, a: [2, { d: null, c: "x" }] }), '{"a":[2,{"c":"x","d":null}],"b":1}');
    assert.equal(canonicalize({ [NFD_A]: 1, z: 2 }), `{"${NFC_A}":1,"z":2}`); // lone NFD key: still NFC'd, not refused
    assert.equal(canonicalize({ constructor: 1, toString: 2 }), '{"constructor":1,"toString":2}');
    assert.equal(canonicalize({ "10": 1, "9": 2 }), '{"9":2,"10":1}'); // integer-key order is the profile
  });
});

describe("a signed envelope cannot gain unsigned members", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pubDer = new Uint8Array(publicKey.export({ format: "der", type: "spki" }));

  async function signed(): Promise<Envelope> {
    const e = {
      v: 2,
      kind: "ar.consent.v1",
      id: "0123456789abcdef",
      iss: "test",
      iat: 1764806400,
      body: { consent: "granted", meta: { [NFC_A]: "signed" } },
    } as unknown as Envelope;
    return signEnvelope(e, privateKey);
  }

  it("the untouched envelope verifies (control)", async () => {
    const e = await signed();
    assert.equal(await verifyEnvelopeSignature(JSON.parse(JSON.stringify(e)), pubDer), true);
  });

  it("rejects a __proto__ member injected into the signed body", async () => {
    const e = await signed();
    const wire = JSON.stringify(e).replace('"body":{', '"body":{"__proto__":{"consent":"withdrawn"},');
    const tampered = JSON.parse(wire) as Envelope;
    assert.ok(Object.hasOwn(tampered.body as object, "__proto__"), "fixture: own __proto__ member present");
    assert.equal(await verifyEnvelopeSignature(tampered, pubDer), false);
  });

  it("rejects an NFD twin of a signed NFC key injected into the body", async () => {
    const e = await signed();
    // `meta` holds only the twins, so no sibling key sorts between them and the
    // pre-fix canonical bytes were identical to the signed ones.
    const tampered = JSON.parse(JSON.stringify(e)) as Envelope;
    ((tampered.body as Record<string, Record<string, unknown>>).meta!)[NFD_A] = "unsigned";
    assert.equal(await verifyEnvelopeSignature(tampered, pubDer), false);
  });

  it("refuses to sign a body with an own __proto__ member", async () => {
    const e = JSON.parse(
      '{"v":2,"kind":"ar.consent.v1","id":"0123456789abcdef","iss":"test","iat":1764806400,"body":{"__proto__":{"a":1}}}',
    ) as Envelope;
    await assert.rejects(() => signEnvelope(e, privateKey), /__proto__/);
  });
});
