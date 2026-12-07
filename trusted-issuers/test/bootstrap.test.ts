import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { BOOTSTRAP_PUBLISHER_KEY, verifyTrustedIssuersList, verifyHashChain } from "../src/index.ts";

const dir = new URL("./fixtures-real/chain/", import.meta.url);
const load = (name: string) => JSON.parse(readFileSync(new URL(name, dir), "utf8"));
const chain = () => readdirSync(dir).sort().map(load);
const byVersion = (v: number) => chain().find((d) => d.version === v);
const NOW = () => new Date("2026-12-10T00:00:00Z");

describe("BOOTSTRAP_PUBLISHER_KEY (2.0.0 pin)", () => {
  it("spki_der is the Ed25519 SPKI of publisher_key (no typo in either)", () => {
    const raw = Buffer.from(BOOTSTRAP_PUBLISHER_KEY.publisher_key.slice("ed25519:".length), "base64url");
    assert.equal(raw.length, 32);
    assert.equal(BOOTSTRAP_PUBLISHER_KEY.spki_der.length, 44);
    assert.deepEqual(Buffer.from(BOOTSTRAP_PUBLISHER_KEY.spki_der.slice(0, 12)).toString("hex"), "302a300506032b6570032100");
    assert.deepEqual(Buffer.from(BOOTSTRAP_PUBLISHER_KEY.spki_der.slice(12)), raw);
  });

  it("the real published list v5 verifies under the pin", async () => {
    const doc = byVersion(5);
    const res = await verifyTrustedIssuersList({ doc, bootstrap: BOOTSTRAP_PUBLISHER_KEY, now: NOW });
    assert.equal(res.ok, true);
  });

  it("the retired key's v4 list does NOT verify under the pin (publisher_key_mismatch)", async () => {
    const doc = byVersion(4);
    const res = await verifyTrustedIssuersList({ doc, bootstrap: BOOTSTRAP_PUBLISHER_KEY, now: NOW });
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.outcome, "publisher_key_mismatch");
  });

  it("the whole real chain v1..v5 replays across the key change (no key-continuity check)", () => {
    const all = chain();
    assert.deepEqual(all.map((d) => d.version), [1, 2, 3, 4, 5]);
    assert.equal(new Set(all.map((d) => d.publisher_key)).size, 2, "two keys in one chain");
    assert.equal(verifyHashChain(all).ok, true);
  });
});
