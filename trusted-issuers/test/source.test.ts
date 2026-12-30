import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { TrustedIssuersSourceFromList } from "../src/source.ts";
import { makeSignedDoc, defaultIssuerRecord } from "./fixtures.ts";

const NOW = new Date("2026-06-01T00:00:00Z");

describe("TrustedIssuersSourceFromList — empty + single-record", () => {
  it("S1 empty issuers list — all lookups return null", () => {
    const { doc } = makeSignedDoc({ issuers: [] });
    const src = TrustedIssuersSourceFromList(doc);
    assert.equal(src.lookup("did:web:anyone.example", NOW), null);
    assert.equal(src.lookup("did:web:other.example", NOW), null);
  });

  it("S2 single active issuer — lookup returns record; unknown returns null", () => {
    const rec = defaultIssuerRecord({ iss: "did:web:active.example" });
    const { doc } = makeSignedDoc({ issuers: [rec] });
    const src = TrustedIssuersSourceFromList(doc);
    assert.deepEqual(src.lookup("did:web:active.example", NOW), { ...rec, list_valid_until: doc.valid_until });
    assert.equal(src.lookup("did:web:unknown.example", NOW), null);
  });

  it("S3 single revoked issuer — lookup returns record with revoked_at set", () => {
    const rec = defaultIssuerRecord({
      iss: "did:web:gone.example",
      revoked_at: "2026-05-15T00:00:00Z",
    });
    const { doc } = makeSignedDoc({ issuers: [rec] });
    const src = TrustedIssuersSourceFromList(doc);
    const got = src.lookup("did:web:gone.example", NOW);
    assert.ok(got, "expected non-null record");
    assert.equal(got.revoked_at, "2026-05-15T00:00:00Z");
  });
});

describe("TrustedIssuersSourceFromList — multi-issuer + ordering", () => {
  it("S4 two issuers (active + revoked) — both lookups return the right record", () => {
    const active = defaultIssuerRecord({ iss: "did:web:a.example" });
    const revoked = defaultIssuerRecord({
      iss: "did:web:b.example",
      revoked_at: "2026-05-10T00:00:00Z",
    });
    const { doc } = makeSignedDoc({ issuers: [active, revoked] });
    const src = TrustedIssuersSourceFromList(doc);
    assert.deepEqual(src.lookup("did:web:a.example", NOW), { ...active, list_valid_until: doc.valid_until });
    assert.deepEqual(src.lookup("did:web:b.example", NOW), { ...revoked, list_valid_until: doc.valid_until });
  });

  it("S5 duplicate iss in list — last-wins via Map (documented governance bug)", () => {
    const first = defaultIssuerRecord({
      iss: "did:web:dup.example",
      added_at: "2026-05-01T00:00:00Z",
      notes: "first entry",
    });
    const second = defaultIssuerRecord({
      iss: "did:web:dup.example",
      added_at: "2026-05-10T00:00:00Z",
      notes: "second entry — last-wins",
    });
    const { doc } = makeSignedDoc({ issuers: [first, second] });
    const src = TrustedIssuersSourceFromList(doc);
    const got = src.lookup("did:web:dup.example", NOW);
    assert.ok(got);
    assert.equal(got.notes, "second entry — last-wins");
  });

  it("S6 case-sensitivity — did:web:Foo.com ≠ did:web:foo.com", () => {
    const rec = defaultIssuerRecord({ iss: "did:web:Foo.com" });
    const { doc } = makeSignedDoc({ issuers: [rec] });
    const src = TrustedIssuersSourceFromList(doc);
    assert.deepEqual(src.lookup("did:web:Foo.com", NOW), { ...rec, list_valid_until: doc.valid_until });
    assert.equal(src.lookup("did:web:foo.com", NOW), null);
  });
});

describe("TrustedIssuersSourceFromList — invocation semantics", () => {
  it("S7 passing any Date does not throw", () => {
    const rec = defaultIssuerRecord({ iss: "did:web:a.example" });
    const { doc } = makeSignedDoc({ issuers: [rec] });
    const src = TrustedIssuersSourceFromList(doc);
    assert.doesNotThrow(() => src.lookup("did:web:a.example", new Date(0)));
    assert.doesNotThrow(() =>
      src.lookup("did:web:a.example", new Date("3000-01-01T00:00:00Z")),
    );
  });

  it("S8 every lookup returns its own copy of the record", () => {
    const rec = defaultIssuerRecord({ iss: "did:web:stable.example" });
    const { doc } = makeSignedDoc({ issuers: [rec] });
    const src = TrustedIssuersSourceFromList(doc);
    const first = src.lookup("did:web:stable.example", NOW);
    const second = src.lookup("did:web:stable.example", NOW);
    assert.deepEqual(first, second);
    assert.notEqual(first, second);
  });

  it("S9 profile-pinned issuer round-trips profiles_pinned correctly", () => {
    const rec = defaultIssuerRecord({
      iss: "did:web:pinned.example",
      profiles_pinned: { "ar.consent.v1": ["dekimu-acr-eu-1.0"] },
    });
    const { doc } = makeSignedDoc({ issuers: [rec] });
    const src = TrustedIssuersSourceFromList(doc);
    const got = src.lookup("did:web:pinned.example", NOW);
    assert.ok(got);
    assert.deepEqual(got.profiles_pinned, {
      "ar.consent.v1": ["dekimu-acr-eu-1.0"],
    });
  });

  it("S10 records with notes round-trip notes through", () => {
    const rec = defaultIssuerRecord({
      iss: "did:web:noted.example",
      notes: "added via key ceremony — see decision 2026-0X-XX",
    });
    const { doc } = makeSignedDoc({ issuers: [rec] });
    const src = TrustedIssuersSourceFromList(doc);
    const got = src.lookup("did:web:noted.example", NOW);
    assert.ok(got);
    assert.equal(
      got.notes,
      "added via key ceremony — see decision 2026-0X-XX",
    );
  });
});

describe("TrustedIssuersSourceFromList — revocation fails closed", () => {
  const iss = "did:web:dup.example";
  const revoked = defaultIssuerRecord({ iss, revoked_at: "2026-05-10T00:00:00Z" });
  const live = defaultIssuerRecord({ iss });

  it("a live duplicate never undoes a revocation, in either order", () => {
    for (const issuers of [[revoked, live], [live, revoked]]) {
      const src = TrustedIssuersSourceFromList(makeSignedDoc({ issuers }).doc);
      assert.equal(src.lookup(iss, NOW)?.revoked_at, revoked.revoked_at);
    }
  });
});

describe("TrustedIssuersSourceFromList — expiry", () => {
  const rec = defaultIssuerRecord({ iss: "did:web:a.example" });
  const gone = defaultIssuerRecord({ iss: "did:web:b.example", revoked_at: "2026-05-10T00:00:00Z" });
  const { doc } = makeSignedDoc({ issuers: [rec, gone] });
  const src = TrustedIssuersSourceFromList(doc);
  const later = new Date(Date.parse(doc.valid_until) + 1);

  it("an expired list returns a live record only to an expiry-aware caller", () => {
    assert.equal(src.lookup("did:web:a.example", later), null);
    assert.equal(
      src.lookup("did:web:a.example", later, { expiryAware: true })?.list_valid_until,
      doc.valid_until,
    );
  });

  it("an expired list still reports a revocation", () => {
    assert.equal(src.lookup("did:web:b.example", later)?.revoked_at, gone.revoked_at);
  });

  it("the hashed list is not touched", () => {
    src.lookup("did:web:a.example", NOW);
    assert.ok(!("list_valid_until" in doc.issuers[0]!));
  });
});
