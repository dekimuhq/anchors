/**
 * Sectigo qualified TSA trust anchor (CA R35). Offline: the fixture is a real token from
 * http://timestamp.sectigo.com/qualified captured 2026-12-21 over the SHA-256 of a throwaway string.
 * R35 is the certificate the Spain trusted list carries as the digital identity of its QTST service.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseTimeStampResp } from "../../src/tsa/response.ts";
import { loadTrustAnchors, defaultTrustAnchorPath } from "../../src/tsa/anchors.ts";
import { verifyTsa } from "../../src/tsa/verify.ts";

const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const SECTIGO = join(pkgRoot, "data", "sectigo-qualified-trust-anchor.json");
const tsr = new Uint8Array(readFileSync("test/tsa/fixtures/sectigo-qualified-sample.tsr"));
const imprint = new Uint8Array(readFileSync("test/tsa/fixtures/sectigo-qualified-sample.imprint"));
const parsed = parseTimeStampResp(tsr);
if (!parsed.granted) throw new Error("fixture setup: status not granted");
const refTime = new Date(parsed.tstInfo.genTime);
const opts = (anchors: ReturnType<typeof loadTrustAnchors>, referenceTime = refTime) => ({
  anchors,
  driftToleranceSec: 300,
  referenceTime,
});

describe("Sectigo qualified TSA anchor", () => {
  it("verifies the captured token, listed, with the qualified-TSA policy OID", () => {
    const r = verifyTsa(tsr, imprint, opts(loadTrustAnchors([SECTIGO])));
    assert.equal(r.verified, true, `reason=${r.reason}`);
    assert.equal(r.listed, true);
    assert.equal(r.policy_oid, "0.4.0.2023.1.1");
    assert.equal(r.anchorName, "Sectigo Qualified Time Stamping CA R35");
  });

  it("negative control: a different imprint is refused", () => {
    const r = verifyTsa(tsr, new Uint8Array(32).fill(0xab), opts(loadTrustAnchors([SECTIGO])));
    assert.equal(r.verified, false);
    assert.equal(r.reason, "tsa_imprint_mismatch");
  });

  it("negative control: without the Sectigo anchor (FreeTSA only) the token is not trusted", () => {
    const r = verifyTsa(tsr, imprint, opts(loadTrustAnchors([defaultTrustAnchorPath()])));
    assert.equal(r.verified, false);
    assert.equal(r.reason, "tsa_unrecognised_anchor");
  });

  it("negative control: a reference time past the anchor's validity is refused", () => {
    const r = verifyTsa(tsr, imprint, opts(loadTrustAnchors([SECTIGO]), new Date("2036-01-01T00:00:00Z")));
    assert.equal(r.verified, false);
  });

  it("the shipped catalog is byte-equal to the workspace data/ catalog", () => {
    assert.deepEqual(
      readFileSync(SECTIGO),
      readFileSync(join(pkgRoot, "..", "data", "sectigo-qualified-trust-anchor.json")),
    );
  });
});
