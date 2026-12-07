/**
 * The publisher pin holds, and the accepted list only moves forward.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeypair } from "@dekimuhq/anchors-envelope";
import {
  makeDefaultTrustedIssuersSource,
  type HighWaterStore,
  type MakeDefaultTrustedIssuersSourceOptions,
  type RefreshEvent,
} from "../src/default-source.ts";
import { sha256OfCanonical } from "../src/chain.ts";
import type { TrustedIssuerListV1 } from "../src/types.ts";
import {
  makeSignedDoc,
  defaultIssuerRecord,
  rawToSpkiDer,
  publisherKeyFingerprint,
  type MakeSignedDocOpts,
} from "./fixtures.ts";

const NOW = new Date("2026-06-01T00:00:00Z");
const GOOD = "did:web:good.example";
const REVOKED = "did:web:revoked.example";

const key = generateKeypair("publisher");
const pin = { publisher_key: publisherKeyFingerprint(key.publicKey), spki_der: rawToSpkiDer(key.publicKey) };

function list(version: number, prev: TrustedIssuerListV1 | null, extra: MakeSignedDocOpts = {}): TrustedIssuerListV1 {
  return makeSignedDoc({
    keypair: key,
    version,
    previous_sha256: prev ? sha256OfCanonical(prev) : null,
    issuers: [defaultIssuerRecord({ iss: GOOD })],
    ...extra,
  }).doc;
}

const v1 = list(1, null, { issuers: [defaultIssuerRecord({ iss: GOOD }), defaultIssuerRecord({ iss: REVOKED })] });
const v2 = list(2, v1);
const v3 = list(3, v2);
const v4 = list(4, v3);

function harness(extra: Partial<MakeDefaultTrustedIssuersSourceOptions> = {}, { pinned = true } = {}) {
  let body: unknown = v1;
  const events: RefreshEvent[] = [];
  const source = makeDefaultTrustedIssuersSource({
    url: "https://x.example/list.json",
    ...(pinned && { bootstrap: pin }),
    fetcher: async () => new Response(JSON.stringify(body), { status: 200 }),
    now: () => NOW,
    onRefresh: (e) => events.push(e),
    ...extra,
  });
  return {
    source,
    async serve(doc: unknown): Promise<RefreshEvent> {
      body = doc;
      await source.refresh();
      return events.at(-1)!;
    },
    trusts: (iss: string) => source.lookup(iss, NOW) !== null,
  };
}

function store(initial: unknown = null): HighWaterStore & { value: unknown } {
  return {
    value: initial,
    async read() {
      return this.value;
    },
    async write(doc) {
      const stored = (this.value as TrustedIssuerListV1 | null)?.version ?? 0;
      if (doc.version > stored) this.value = doc;
    },
  };
}

describe("publisher pin", () => {
  const stranger = makeSignedDoc({ publisher: "did:web:stranger.example" });

  it("refuses a list signed by an unpinned key without asking the resolver", async () => {
    let asked = false;
    const h = harness({
      resolver: async () => {
        asked = true;
        return stranger.spki_der;
      },
    });
    assert.equal((await h.serve(stranger.doc)).outcome, "publisher_key_mismatch");
    assert.equal(asked, false);
    assert.equal(h.trusts("did:web:issuer.example"), false);
  });

  it("without a pin, asks the resolver only about the expected publisher", async () => {
    let asked = false;
    const h = harness(
      {
        publisher: "did:web:dekimu.com",
        resolver: async () => {
          asked = true;
          return stranger.spki_der;
        },
      },
      { pinned: false },
    );
    assert.equal((await h.serve(stranger.doc)).outcome, "publisher_key_mismatch");
    assert.equal(asked, false);
  });

  it("without a pin or an expected publisher, refuses to start", () => {
    assert.throws(() => harness({ resolver: async () => stranger.spki_der }, { pinned: false }), TypeError);
  });

  it("treats an empty pin list as misconfiguration, not as unpinned", () => {
    assert.throws(
      () => harness({ bootstrap: [], publisher: "did:web:dekimu.com", resolver: async () => stranger.spki_der }, { pinned: false }),
      TypeError,
    );
  });

  it("accepts any key of a pin list", async () => {
    const other = generateKeypair("next");
    const h = harness({
      bootstrap: [{ publisher_key: publisherKeyFingerprint(other.publicKey), spki_der: rawToSpkiDer(other.publicKey) }, pin],
    });
    assert.equal((await h.serve(v1)).outcome, "ok");
  });
});

describe("the list only moves forward", () => {
  it("refuses an older list and keeps the revocation", async () => {
    const h = harness();
    await h.serve(v1);
    await h.serve(v2);
    assert.equal(h.trusts(REVOKED), false);
    assert.equal((await h.serve(v1)).outcome, "rollback");
    assert.equal(h.trusts(REVOKED), false);
  });

  it("refuses another document at the same version", async () => {
    const h = harness();
    await h.serve(v1);
    await h.serve(v2);
    const forked = list(2, v1, { issuers: [defaultIssuerRecord({ iss: REVOKED })] });
    assert.equal((await h.serve(forked)).outcome, "fork");
    assert.equal(h.trusts(REVOKED), false);
  });

  it("refuses the next version when it does not link back", async () => {
    const h = harness();
    await h.serve(v1);
    assert.equal((await h.serve(list(2, null))).outcome, "unlinked");
  });

  it("walks a gap through fetchVersion", async () => {
    const h = harness({ fetchVersion: async (v) => [v1, v2, v3][v - 1] });
    await h.serve(v1);
    const event = await h.serve(v4);
    assert.equal(event.outcome, "ok");
    assert.equal(event.unlinkedGap, undefined);
  });

  it("refuses a gap whose intermediate is missing or foreign", async () => {
    for (const fetchVersion of [
      async () => {
        throw new Error("404");
      },
      async (v: number) => (v === 2 ? list(2, null) : v3),
    ]) {
      const h = harness({ fetchVersion });
      await h.serve(v1);
      assert.equal((await h.serve(v4)).outcome, "unlinked");
    }
  });

  it("without fetchVersion, accepts a gap and says so", async () => {
    const h = harness();
    await h.serve(v1);
    const event = await h.serve(v4);
    assert.equal(event.outcome, "ok");
    assert.equal(event.unlinkedGap, true);
  });
});

describe("persisted floor", () => {
  it("writes the accepted list, and a new process refuses an older one", async () => {
    const highWater = store();
    const first = harness({ highWater });
    await first.serve(v2);
    assert.deepEqual(highWater.value, v2);

    const restarted = harness({ highWater });
    assert.equal((await restarted.serve(v1)).outcome, "rollback");
    assert.equal(restarted.trusts(GOOD), true, "serves the stored list");
    assert.equal(restarted.trusts(REVOKED), false);
  });

  it("keeps an expired stored list as the floor", async () => {
    const expired = list(2, v1, { issued_at: "2026-03-01T00:00:00Z", valid_until: "2026-03-31T00:00:00Z" });
    const h = harness({ highWater: store(expired) });
    assert.equal((await h.serve(v1)).outcome, "rollback");
  });

  it("ignores a stored list that does not verify, and reports it", async () => {
    const h = harness({ highWater: store(makeSignedDoc({ version: 99 }).doc) });
    const event = await h.serve(v1);
    assert.equal(event.outcome, "ok");
    assert.match(event.storeError!, /does not verify/);
  });


  it("reports a stored value that cannot be serialised", async () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    const event = await harness({ highWater: store(cyclic) }).serve(v1);
    assert.equal(event.outcome, "ok");
    assert.match(event.storeError!, /does not verify/);
  });

  const down: HighWaterStore = {
    read: async () => {
      throw new Error("down");
    },
    write: async () => {},
  };

  it("accepts nothing when the store is unreadable on a cold start", async () => {
    const h = harness({ highWater: down });
    assert.equal((await h.serve(v1)).outcome, "store_unavailable");
    assert.equal(h.trusts(GOOD), false);
  });

  it("keeps its in-memory floor when the store stops answering", async () => {
    const backing = store();
    let broken = false;
    const h = harness({
      highWater: {
        read: async () => (broken ? down.read() : backing.read()),
        write: async (doc) => backing.write(doc),
      },
    });
    await h.serve(v2);
    broken = true;
    const event = await h.serve(v1);
    assert.equal(event.outcome, "rollback");
    assert.match(event.storeError!, /read failed/);
  });

  it("reports a failed write", async () => {
    const h = harness({
      highWater: {
        read: async () => null,
        write: async () => {
          throw new Error("readonly");
        },
      },
    });
    const event = await h.serve(v1);
    assert.equal(event.outcome, "ok");
    assert.match(event.storeError!, /write failed/);
  });
});

describe("one spelling per list", () => {
  it("refuses a re-spelled signature, so the real list still lands", async () => {
    const h = harness();
    await h.serve(v1);
    for (const sig of [`${v2.sig} `, `${v2.sig}==`, v2.sig.slice(0, -1) + (v2.sig.endsWith("A") ? "B" : "A")]) {
      assert.notEqual((await h.serve({ ...v2, sig })).outcome, "ok");
    }
    assert.equal((await h.serve(v2)).outcome, "ok");
    assert.equal((await h.serve(v3)).outcome, "ok");
  });

  it("refuses a string that only matches the signed one after normalisation", async () => {
    const signed = list(1, null, { issuers: [defaultIssuerRecord({ iss: "did:web:K.example" })] });
    const swapped = JSON.parse(JSON.stringify(signed).replace("did:web:K", "did:web:\u212A"));
    assert.equal((await harness().serve(swapped)).outcome, "schema_invalid");
  });
});

describe("calls that never answer", () => {
  const never = new Promise<never>(() => {});

  it("gives up on a hung store and recovers on the next refresh", async () => {
    let hung = true;
    const h = harness({ callTimeoutMs: 20, highWater: { read: async () => (hung ? never : null), write: async () => {} } });
    assert.equal((await h.serve(v1)).outcome, "store_unavailable");
    hung = false;
    assert.equal((await h.serve(v1)).outcome, "ok");
  });

  it("gives up on a hung write and a hung fetchVersion", async () => {
    const h = harness({
      callTimeoutMs: 20,
      highWater: { read: async () => null, write: () => never },
      fetchVersion: () => never,
    });
    assert.match((await h.serve(v1)).storeError!, /write failed: timed out/);
    assert.equal((await h.serve(v4)).outcome, "unlinked");
  });
});

describe("what the caller is told", () => {
  it("flags an expired list being served, whatever the outcome", async () => {
    const expired = list(2, v1, { issued_at: "2026-03-01T00:00:00Z", valid_until: "2026-03-31T00:00:00Z" });
    const event = await harness({ highWater: store(expired) }).serve(v1);
    assert.equal(event.outcome, "rollback");
    assert.equal(event.expired, true);
  });

  it("accepts a gap longer than the walk limit and says so", async () => {
    const h = harness({ fetchVersion: async () => null });
    await h.serve(v1);
    const event = await h.serve(list(200, null));
    assert.equal(event.outcome, "ok");
    assert.equal(event.unlinkedGap, true);
  });
});
