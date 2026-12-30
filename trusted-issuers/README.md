# @dekimuhq/anchors-trusted-issuers

Signed allowlist + hash-chain governance for the Anchored Receipts protocol family.

> **Status:** 3.x. `BOOTSTRAP_PUBLISHER_KEY` is the second production publisher key, pinned in 2.0.0 (2026-12-07); the first (1.0.x) is retired. See [`ROTATIONS.md`](./ROTATIONS.md). A rotation of that key is a MAJOR version bump.

## What this is

`@dekimuhq/anchors-trusted-issuers` is the default `TrustedIssuersSource` implementation for `@dekimuhq/did-web-resolver` 0.6.0+'s `verifyIssuerKey` (a peer dependency). The allowlist is a signed `ar.trusted_issuers.v1` document published at `verify.dekimu.com/.well-known/dekimu-trusted-issuers.json` and mirrored append-only at `dekimuhq/anchors-trusted-issuers-chain`. Full governance model is described in the cross-issuer interop master plan §2 (internal design record, not published).

## What this is not

- Not a CA. This package does not issue certificates or manage PKI hierarchies.
- Not a general-purpose trust framework outside Anchored Receipts.
- Does NOT auto-add issuers to the allowlist. Governance is maintainer-approved PRs on the chain repo per master plan §2.5; this package implements that flow, it does not bypass it.
- Does NOT decide policy on `valid_untrusted` / `valid_revoked` outcomes. The caller decides whether to fail-closed or warn-and-accept — this package only provides the lookup.

## Install

```bash
npm install @dekimuhq/anchors-trusted-issuers
```

## Surface

The full public surface is exported from `src/index.ts`:

```ts
export type { TrustedIssuerListV1, TrustedIssuerListUnsignedV1, TrustedIssuerRecord, FamilySlug, PqcMandate } from "./types.ts";
export { parseTrustedIssuerList } from "./schema.ts";
export { fetchTrustedIssuers } from "./fetch.ts";
export { verifyTrustedIssuersList } from "./verify.ts";
export { TrustedIssuersSourceFromList } from "./source.ts";
export { verifyHashChain, sha256OfCanonical } from "./chain.ts";
export { BOOTSTRAP_PUBLISHER_KEY } from "./bootstrap.ts";
export { makeDefaultTrustedIssuersSource } from "./default-source.ts";
export { issuerPqcRequirement, satisfiesIssuerPqc, makeVerifyIssuerPqc } from "./pqc-policy.ts";
```

## Scope of an entry

`families` holds claim-type nouns (`consent`, covering every version of `ar.consent.v1`) or full claim types (`ar.consent.v1`). Family acronyms such as `acr` match nothing. The noun table is in `meta/FAMILY-CONSISTENCY.md` §8.2. `profiles_pinned` is parsed but not enforced.

```ts
const source = makeDefaultTrustedIssuersSource({
  url: "https://verify.dekimu.com/.well-known/dekimu-trusted-issuers.json",
  bootstrap: BOOTSTRAP_PUBLISHER_KEY,
  highWater: { read: () => db.get(KEY), write: (doc) => db.setIfHigherVersion(KEY, doc) },
});
```

## What the default source accepts

- **Publisher.** Pass `bootstrap` (one pin, or several during a rotation). A list signed by any other key is refused and the resolver is not called. Without a pin, pass `resolver` and `publisher`: the resolver is asked only about that DID. With neither, construction throws.
- **Encoding.** `sig` must be canonical base64url and every string NFC-normalised.
- **Forward only.** After a list is accepted, an older one is refused (`rollback`), another document at the same version is refused (`fork`), and the next version must link back by `previous_sha256` (`unlinked`).
- **Gaps.** Pass `fetchVersion` to check every link across skipped versions. Without it, or for a gap over 100 versions, the gap is accepted and `onRefresh` reports `unlinkedGap`.
- **Restarts.** The floor lives in memory. Pass `highWater` to persist it, in a store only your verifier can write. `read` must throw only when the store did not answer (a new process then accepts nothing), and return whatever it holds otherwise. If the stored value stops verifying, `onRefresh` reports `storeError`; delete it.
- **Expiry.** An expired accepted list is kept, and `onRefresh` reports `expired`. `lookup` then returns a revoked record as before, and any other record only to a caller that passes `{ expiryAware: true }` and checks `list_valid_until`. `verifyIssuerKey` does that, and trusts such a record only for an `effectiveTime` not after the list's `valid_until`.
- **Not covered.** A new process without a stored list accepts any list inside its validity window, and refuses an expired one, so it is stricter than a process that accepted the list while it was valid.

## Security model

See [`SECURITY.md`](./SECURITY.md) for the per-package security policy and bootstrap key handling rules. Full governance table — including trust decisions, publisher key rotation, and allowlist approval flow — is in master plan §2.5 (internal design record, not published).

Rotation cadence: 1 year / 90-day overlap window / MAJOR version bump per rotation. Any change to `BOOTSTRAP_PUBLISHER_KEY` requires a published rotation entry in [`ROTATIONS.md`](./ROTATIONS.md) and, where the old key is still available, a coordinated 90-day migration window.

## Versioning

3.0.x, semver. A change to `BOOTSTRAP_PUBLISHER_KEY` is a MAJOR bump, because verifiers on older versions cannot trust a list signed by the new key; pin the version you have reviewed.

## License

Apache-2.0.
