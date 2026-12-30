import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import {
  makeVerifyIssuerTrust,
  verifyIssuerKey,
  type TrustedIssuerRecord,
  type TrustedIssuersSource,
  type VerifyIssuerKeyOptions,
} from "../src/index.ts";

const ISS = "did:web:competitor.com";
const { publicKey } = generateKeyPairSync("ed25519");
const SPKI = publicKey.export({ type: "spki", format: "der" });
const ISS_KEY = "ed25519:" + SPKI.subarray(SPKI.length - 32).toString("base64url");
const NOW = () => new Date("2026-06-01T00:00:00Z");
const BEFORE = new Date("2026-04-01T00:00:00Z");
const EXPIRED = "2026-05-01T00:00:00Z";

const fetcher: typeof fetch = async () =>
  new Response(
    JSON.stringify({
      version: 1,
      keys: [
        {
          iss_key: ISS_KEY,
          public_key_der_base64: SPKI.toString("base64"),
          valid_from: "2026-01-01T00:00:00Z",
          valid_until: null,
        },
      ],
    }),
  );

function source(over: Partial<TrustedIssuerRecord> = {}): TrustedIssuersSource {
  const record: TrustedIssuerRecord = {
    iss: ISS,
    added_at: "2026-01-01T00:00:00Z",
    revoked_at: null,
    families: ["consent", "ar.erasure.v1"],
    profiles_pinned: null,
    notes: null,
    list_valid_until: null,
    ...over,
  };
  return { lookup: () => record };
}

async function trust(over: Partial<VerifyIssuerKeyOptions> = {}) {
  const r = await verifyIssuerKey({
    iss: ISS,
    iss_key: ISS_KEY,
    fetcher,
    now: NOW,
    trustedIssuers: source(),
    claim_type: "ar.consent.v1",
    ...over,
  });
  return [r.outcome, r.reason.split(":")[0]];
}

const TRUSTED = ["valid_trusted", "trusted_since"];
const NOT_SCOPED = ["valid_untrusted", "issuer_not_scoped"];
const LIST_EXPIRED = ["valid_untrusted", "issuer_list_expired"];

describe("verifyIssuerKey — claim_type scope", () => {
  it("a noun covers every version, a full claim type only itself", async () => {
    assert.deepEqual(await trust({ claim_type: "ar.consent.v2" }), TRUSTED);
    assert.deepEqual(await trust({ claim_type: "ar.erasure.v1" }), TRUSTED);
    assert.deepEqual(await trust({ claim_type: "ar.erasure.v2" }), NOT_SCOPED);
    assert.deepEqual(await trust({ claim_type: "ar.withdrawal.v1" }), NOT_SCOPED);
  });

  it("acronyms, a missing claim_type and malformed ones are out of scope", async () => {
    assert.deepEqual(await trust({ trustedIssuers: source({ families: ["acr"] }) }), NOT_SCOPED);
    assert.deepEqual(await trust({ claim_type: undefined }), NOT_SCOPED);
    assert.deepEqual(await trust({ claim_type: "consent" }), NOT_SCOPED);
    assert.deepEqual(await trust({ claim_type: "ar.consent" }), NOT_SCOPED);
  });
});

describe("verifyIssuerKey — list expiry", () => {
  const expired = source({ list_valid_until: EXPIRED });

  it("an expired list is not trusted unless an earlier effective time is given", async () => {
    assert.deepEqual(await trust({ trustedIssuers: expired }), LIST_EXPIRED);
    assert.deepEqual(await trust({ trustedIssuers: expired, effectiveTime: BEFORE }), TRUSTED);
    assert.deepEqual(
      await trust({ trustedIssuers: expired, effectiveTime: async () => BEFORE }),
      TRUSTED,
    );
    assert.deepEqual(
      await trust({ trustedIssuers: expired, effectiveTime: new Date(EXPIRED) }),
      TRUSTED,
    );
  });

  it("anything that is not a time counts as expired", async () => {
    const bad: VerifyIssuerKeyOptions["effectiveTime"][] = [
      new Date("nope"),
      () => BEFORE.toISOString() as unknown as Date,
      () => null as unknown as Date,
      () => {
        throw new Error("no proof");
      },
      () => Promise.reject(new Error("no proof")),
    ];
    for (const effectiveTime of bad) {
      assert.deepEqual(
        await trust({ effectiveTime, trustedIssuers: source({ list_valid_until: "2030-01-01T00:00:00Z" }) }),
        LIST_EXPIRED,
      );
    }
    assert.deepEqual(
      await trust({ trustedIssuers: source({ list_valid_until: "nope" }) }),
      LIST_EXPIRED,
    );
  });

  it("an unset expiry is not trusted", async () => {
    assert.deepEqual(await trust({ trustedIssuers: source({ list_valid_until: undefined }) }), [
      "valid_untrusted",
      "issuer_list_expiry_unknown",
    ]);
  });

  it("revocation stands whatever the scope or effective time", async () => {
    const revoked = source({ revoked_at: "2026-05-15T00:00:00Z", list_valid_until: EXPIRED });
    for (const claim_type of ["ar.consent.v1", undefined]) {
      assert.equal(
        (await trust({ trustedIssuers: revoked, effectiveTime: BEFORE, claim_type }))[0],
        "valid_revoked",
      );
    }
  });
});

describe("makeVerifyIssuerTrust — never takes a time from the receipt", () => {
  const trustedIssuers = source({ list_valid_until: EXPIRED });
  const base = { iss: ISS, iss_key: ISS_KEY, claim_type: "ar.consent.v1" };
  const early = BEFORE.toISOString();

  for (const [name, claimed] of [
    ["iat", { iat: early }],
    ["anchor.log_time", { anchor: { log_time: early } }],
    ["tsa.issued_at", { tsa: { issued_at: early } }],
  ] as const) {
    it(`ignores ${name}`, async () => {
      const fn = makeVerifyIssuerTrust({ trustedIssuers, fetcher, now: NOW });
      const r = await fn({ ...base, ...claimed });
      assert.equal(r.outcome, "valid_untrusted");
      assert.equal(r.reason, "issuer_list_expired");
    });
  }

  it("passes the envelope to the callback and reads claim_type from it", async () => {
    let seen: unknown;
    const fn = makeVerifyIssuerTrust({
      trustedIssuers,
      fetcher,
      now: NOW,
      effectiveTime: (envelope: unknown) => {
        seen = envelope;
        return BEFORE;
      },
    });
    assert.equal((await fn(base)).outcome, "valid_trusted");
    assert.equal(seen, base);
  });
});

describe("verifyIssuerKey — revocation fails closed", () => {
  it("an unreadable revoked_at or clock reads as revoked", async () => {
    for (const revoked_at of ["", "15/05/2026"]) {
      assert.equal((await trust({ trustedIssuers: source({ revoked_at }) }))[0], "valid_revoked");
    }
    const r = await trust({
      trustedIssuers: source({ revoked_at: "2026-05-15T00:00:00Z" }),
      now: () => new Date("nope"),
    });
    assert.equal(r[0], "valid_revoked");
  });
});
