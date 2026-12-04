/**
 * GHSA-7fmr-ffc2-3x9c follow-up (adversarial review of the fix): once
 * canonicalize refuses an own `__proto__` key, a status list carrying one
 * must read as a failed signature, NOT throw. A throw skipped the rollback
 * high-water restore, so a junk list followed by a replay of an older genuine
 * list un-revoked a revoked receipt.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { verifyCredentialStatus } from "../../src/status/reconcile.ts";
import { InMemoryStatusCache } from "../../src/status/cache.ts";
import { verifyStatusListCredentialSignature } from "../../src/status/verify.ts";
import { makeSignedStatusList } from "./_make-signed-list.mts";

const URL_A = "https://verify.dekimu.com/status/tenantA";
const envelope = {
  v: 2,
  id: "01HXX0000000000000000BINDING1",
  claim_type: "ar.consent.v1",
  iss: "did:web:bank.example",
  iss_key: `ed25519:${"A".repeat(43)}`,
  subject: "sha256:" + "a".repeat(64),
  iat: "2026-05-17T00:00:00Z",
  exp: null,
  prev: null,
  policy_uri: "https://bank.example/policy",
  policy_hash: "sha256:" + "b".repeat(64),
  policy_version: "1.0.0",
  tsa: null,
  credentialStatus: {
    id: `${URL_A}#5`,
    type: "StatusList2021Entry",
    statusPurpose: "revocation",
    statusListIndex: "5",
    statusListCredential: URL_A,
  },
  anchor: null,
  sig: "x",
  countersig: null,
  body: {},
} as never;

const serve = (text: string) =>
  (async () => new Response(text, { status: 200, headers: { "content-type": "application/json" } })) as never;

describe("status list: a refused member never erases the rollback high-water mark", () => {
  const keypair = generateKeyPairSync("ed25519");
  const current = makeSignedStatusList({ bitIndex: 5, bitValue: 1, credentialUrl: URL_A, keypair, validFrom: "2026-11-20T00:00:00Z" });
  const older = makeSignedStatusList({ bitIndex: 5, bitValue: 0, credentialUrl: URL_A, keypair, validFrom: "2026-01-01T00:00:00Z" });
  const junk = JSON.stringify(current.credential).replace(/^\{/, '{"__proto__":{},');

  it("signature check returns false (does not throw) on an own __proto__ member", async () => {
    assert.equal(await verifyStatusListCredentialSignature(JSON.parse(junk), current.rootKey), false);
  });

  it("revoked → junk with __proto__ → older replay still reads revoked/rollback, never active", async () => {
    const storage = new InMemoryStatusCache(8);
    const cfg = { freshTtlSec: 0, staleTtlSec: 86400, maxEntries: 8, storage };
    const run = (text: string) =>
      verifyCredentialStatus(envelope, { rootKey: current.rootKey, cacheConfig: cfg, _testFetch: serve(text) });

    assert.equal((await run(JSON.stringify(current.credential))).state, "revoked");
    await run(JSON.stringify(older.credential)); // rollback refused
    await assert.doesNotReject(() => run(junk));
    const after = await run(JSON.stringify(older.credential));
    assert.notEqual(after.state, "active");
  });
});
