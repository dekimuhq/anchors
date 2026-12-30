/**
 * Signed list lifetime (audit C-13): a list carries a signed `validUntil`, and a
 * missing or past one is not an answer, whether the list was fetched or cached.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { verifyCredentialStatus } from "../../src/status/reconcile.ts";
import { InMemoryStatusCache } from "../../src/status/cache.ts";
import type { Envelope } from "../../src/envelope-types.ts";
import { makeSignedStatusList, type SignedListOpts } from "./_make-signed-list.mts";

const URL = "https://verify.dekimu.com/status/tenantA";
const env = {
  id: "01HXX0000000000000000EXPIRY01",
  credentialStatus: {
    id: `${URL}#5`,
    type: "StatusList2021Entry",
    statusPurpose: "revocation",
    statusListIndex: "5",
    statusListCredential: URL,
  },
} as unknown as Envelope;

const at = (offsetSec: number) => new Date(Date.now() + offsetSec * 1000).toISOString();
const list = (o: Partial<SignedListOpts> = {}) =>
  makeSignedStatusList({ bitIndex: 5, bitValue: 0, credentialUrl: URL, ...o });
const serve = (body: unknown): typeof fetch =>
  (async () => new Response(JSON.stringify(body), { status: 200 })) as unknown as typeof fetch;
const down = (async () => {
  throw new Error("offline");
}) as unknown as typeof fetch;

async function reason(o: Partial<SignedListOpts>): Promise<string> {
  const l = list(o);
  const r = await verifyCredentialStatus(env, { rootKey: l.rootKey, _testFetch: serve(l.credential) });
  return r.state === "list_mismatch" ? r.reason : r.state;
}

test("a future validUntil passes; 300 s of clock skew is allowed", async () => {
  assert.equal(await reason({ validUntil: at(3600) }), "active");
  assert.equal(await reason({ validUntil: at(-200) }), "active");
});

test("a past, missing, unreadable or inverted validUntil is rejected", async () => {
  assert.equal(await reason({ validUntil: at(-400) }), "list_expired");
  assert.equal(await reason({ validUntil: null }), "list_validUntil_missing");
  assert.equal(await reason({ validUntil: "not-a-date" }), "list_validUntil_invalid");
  assert.equal(await reason({ validFrom: at(3600), validUntil: at(3600) }), "list_validUntil_invalid");
});

test("an expired list from the cache is rejected when the refetch is unreachable", async () => {
  const l = list({ validUntil: at(-400) });
  const storage = new InMemoryStatusCache(8);
  await storage.set(URL, { fetched_at: Date.now(), fresh_until: Date.now() + 60_000, body: l.credential });
  const r = await verifyCredentialStatus(env, {
    rootKey: l.rootKey,
    cacheConfig: { freshTtlSec: 3600, staleTtlSec: 86400, storage },
    _testFetch: down,
  });
  assert.equal(r.state, "list_mismatch");
  if (r.state === "list_mismatch") assert.equal(r.reason, "list_expired");
});

test("a fresh cache entry whose list has expired is refetched without its etag", async () => {
  const keypair = generateKeyPairSync("ed25519");
  const old = list({ keypair, validUntil: at(-400) });
  const next = list({ keypair, validFrom: at(-60), validUntil: at(3600) });
  const storage = new InMemoryStatusCache(8);
  await storage.set(URL, {
    fetched_at: Date.now(),
    fresh_until: Date.now() + 60_000,
    body: old.credential,
    etag: '"v1"',
  });
  let sentEtag: string | undefined = "unset";
  const fetcher = (async (_u: string, init?: { headers?: Record<string, string> }) => {
    sentEtag = init?.headers?.["if-none-match"];
    return new Response(JSON.stringify(next.credential), { status: 200 });
  }) as unknown as typeof fetch;
  const r = await verifyCredentialStatus(env, {
    rootKey: next.rootKey,
    cacheConfig: { freshTtlSec: 3600, staleTtlSec: 86400, storage },
    _testFetch: fetcher,
  });
  assert.equal(r.state, "active");
  assert.equal(sentEtag, undefined);
});
