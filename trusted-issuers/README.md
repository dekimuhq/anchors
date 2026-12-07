# @dekimuhq/anchors-trusted-issuers

Signed allowlist + hash-chain governance for the Anchored Receipts protocol family.

> **Status:** 2.0.x. `BOOTSTRAP_PUBLISHER_KEY` is the second production publisher key, pinned in 2.0.0 (2026-12-07); the first (1.0.x) is retired. See [`ROTATIONS.md`](./ROTATIONS.md). A rotation of that key is a MAJOR version bump.

## What this is

`@dekimuhq/anchors-trusted-issuers` is the default `TrustedIssuersSource` implementation for `@dekimuhq/did-web-resolver` 0.3.0+'s `verifyIssuerKey`. The allowlist is a signed `ar.trusted_issuers.v1` document published at `verify.dekimu.com/.well-known/dekimu-trusted-issuers.json` and mirrored append-only at `dekimuhq/anchors-trusted-issuers-chain`. Full governance model is described in the cross-issuer interop master plan §2 (internal design record, not published).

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

## Security model

See [`SECURITY.md`](./SECURITY.md) for the per-package security policy and bootstrap key handling rules. Full governance table — including trust decisions, publisher key rotation, and allowlist approval flow — is in master plan §2.5 (internal design record, not published).

Rotation cadence: 1 year / 90-day overlap window / MAJOR version bump per rotation. Any change to `BOOTSTRAP_PUBLISHER_KEY` requires a published rotation entry in [`ROTATIONS.md`](./ROTATIONS.md) and, where the old key is still available, a coordinated 90-day migration window.

## Versioning

2.0.x, semver. A change to `BOOTSTRAP_PUBLISHER_KEY` is a MAJOR bump, because verifiers on older versions cannot trust a list signed by the new key; pin the version you have reviewed.

## License

Apache-2.0.
