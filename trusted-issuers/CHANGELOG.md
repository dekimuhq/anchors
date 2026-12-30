# Changelog

## 3.0.0

### Major Changes

- 5f59818: **Breaking.** A listed issuer is now `valid_trusted` only for what its entry covers and only while the list is valid. Accept a receipt as trusted on `outcome === "valid_trusted"`; `matched_record` (and `trusted_issuer_record` in verify results) is also set on some `valid_untrusted` results.

  - `families` is matched against the receipt's `claim_type`: a noun (`consent`) or a full claim type (`ar.consent.v1`). Family acronyms (`acr`) no longer match. Anything else is `valid_untrusted`, reason `issuer_not_scoped`. `verifyIssuerKey` takes the new `claim_type` option; `makeVerifyIssuerTrust` reads it from the envelope and takes `effectiveTime` only as a callback.
  - A record now carries `list_valid_until`. Past it the issuer is `valid_untrusted` (`issuer_list_expired`) unless `effectiveTime` proves the receipt existed before. A custom `TrustedIssuersSource` must set it: a date, or `null` for a list with no expiry. Left unset, the issuer is not trusted (`issuer_list_expiry_unknown`).
  - `TrustedIssuersSource.lookup` takes a third argument. Without `expiryAware`, the trusted-issuers sources return null for a non-revoked issuer on an expired list.
  - `@dekimuhq/anchors-trusted-issuers` now takes `@dekimuhq/did-web-resolver` as a peer dependency, 0.6.0 or later: older resolvers do not check scope.
  - Fixed: an unreadable `revoked_at`, or a second live entry for a revoked `iss`, no longer reads as trusted.
  - Otherwise revocation is unchanged. `profiles_pinned` is still not enforced. The ACR and ARR v1 verifiers do not surface `valid_untrusted`.

### Patch Changes

- Updated dependencies [5f59818]
  - @dekimuhq/did-web-resolver@0.6.0

## 2.1.5

### Patch Changes

- Updated dependencies [9910ecf]
  - @dekimuhq/anchors-envelope@0.32.0

## 2.1.4

### Patch Changes

- Updated dependencies [a5097de]
  - @dekimuhq/anchors-envelope@0.31.0

## 2.1.3

### Patch Changes

- Updated dependencies [3482cc3]
- Updated dependencies [a0a3c02]
  - @dekimuhq/anchors-envelope@0.30.0

## 2.1.2

### Patch Changes

- Updated dependencies [95e6b52]
  - @dekimuhq/anchors-envelope@0.29.0

## 2.1.1

### Patch Changes

- Updated dependencies [4bafbec]
- Updated dependencies [a5e31c6]
- Updated dependencies [c8ace32]
  - @dekimuhq/anchors-envelope@0.28.0

## 2.1.0

### Minor Changes

- Security (GHSA-9hg6-j486-638r). The publisher pin is now enforced: a list signed by an unpinned key is refused and the resolver is not asked about the list's own `publisher`. The default source only moves forward (`rollback`, `fork`, `unlinked`), and can persist its floor with `highWater` and check version gaps with `fetchVersion`. `bootstrap` also accepts a list of pins.

  Behaviour change: without `bootstrap` you must now pass `publisher` (the expected DID) with `resolver`, otherwise `makeDefaultTrustedIssuersSource` throws. A list whose `sig` is not canonical base64url, or whose strings are not NFC, is refused.

## 2.0.0

### Major Changes

- 6331651: Pin the new publisher key `ed25519:UnqkDPf5JqjrREQ_rGTzvtTKMg2gPiVAf7KEGwrygGU` as `BOOTSTRAP_PUBLISHER_KEY`. The previous key's seed could not be recovered, so lists from v5 on are signed by the new key and 1.x verifiers will reject them as `publisher_key_mismatch`. Upgrade to 2.0.0; see ROTATIONS.md.

## 1.0.2

### Patch Changes

- Updated dependencies [0d50794]
  - @dekimuhq/anchors-envelope@0.27.0

## 1.0.1

### Patch Changes

- First release from the public `dekimuhq/anchors` repository: package metadata now points at it (`repository`, `homepage`, `bugs`), `publishConfig.access` is `public`, `engines.node` is declared as `>=24.6.0`, and every tarball ships a README and the Apache-2.0 LICENSE. No API changes.
- Updated dependencies
  - @dekimuhq/anchors-envelope@0.26.2
  - @dekimuhq/did-web-resolver@0.5.1

## 1.0.0

### Major Changes

- f275eb2: Pin the real `BOOTSTRAP_PUBLISHER_KEY` from the Phase B6 genesis ceremony (2026-07-17): `ed25519:1xTV4r0WgqzcrRy-A-JPJBdQPleWUReSxfRO9x9Yifk`. Replaces the `PLACEHOLDER_B6_PENDING` sentinel + zero-length SPKI. MAJOR per governance — verifiers on older versions cannot trust `ar.trusted_issuers.v1` lists signed by this key. Genesis admits `did:web:dekimu.com:autonomy` (families: action).

### Patch Changes

- 28c64ff: Re-sync internal dependency ranges so npm links the workspace instead of fetching stale published copies.

  Five internal 0.x carets could not admit their own workspace version (`^0.6.6` cannot match `0.7.0`), so npm resolved those packages from the registry, and those older tarballs pinned `@dekimuhq/anchors-envelope@^0.18.1` — materialising envelope 0.18.x in nested `node_modules` where `cli` then compiled against it. Every `anchors-envelope` range is now `^0.26.1` (the published version, matching the workspace source), and the five broken internal pins admit their workspace versions.

  This removes the root cause of the nesting, so the root `postinstall` rm -rf and the explicit `npm run postinstall` step in `anchors-ci.yml` are both deleted — the workaround was masking the drift that created it.

## 0.2.0

### Minor Changes

- 4c70915: v1.3 R3 issuer PQC-migration enforcement (verify-side flip).

  - envelope: `HybridVerifyResult.validAlgs` (the verified-algorithm set); `VerifyIssuerPqc`/`VerifyIssuerPqcInput`/`IssuerPqcVerdict` seam types; family-verify-pipeline Step 5.6 invokes the injected `verifyIssuerPqc` after issuer-trust resolves to a matched record, deriving `receiptSigAlg` (highest-rank VALID alg) from `validAlgs` — never the self-described `sig_alg`. Fail-closed guard: supplying `verifyIssuerPqc` without `verifyIssuerTrust` rejects with `issuer_pqc_requires_trust_dispatch` (closes a silent-non-enforcement gap; doubt-driven).
  - trusted-issuers: `makeVerifyIssuerPqc({resolveEffectiveTime?, now?})` composes the pure `satisfiesIssuerPqc` with the effectiveTime contract (`?? now` = fail-toward-rejection); `issuerPqcRequirement`/`satisfiesIssuerPqc` pure policy + `pqc-policy` exports.
  - did-web-resolver: optional `pqc_mandatory` (`PqcMandate {min_sig_alg, mandatory_from}`) on `TrustedIssuerRecord`.

  Additive; no envelope wire change; inert until a verifier supplies `verifyIssuerPqc` AND an issuer record carries `pqc_mandatory`. Phase 2b (trustworthy inclusion-proof `effectiveTime` + PQC list-signing) deferred.

### Patch Changes

- Updated dependencies [4c70915]
  - @dekimuhq/did-web-resolver@0.5.0

## 0.1.4

### Patch Changes

- e365570: Ship built `dist` (`*.js` + `*.d.ts`) instead of raw `src/*.ts`.

  Every publishable anchors package now publishes a compiled `dist` tree with declaration
  files, built via `tsc -p tsconfig.build.json` (`rewriteRelativeImportExtensions` rewrites
  `.ts` import specifiers to `.js`). `main`/`types`/`exports` point at `dist`; `files` drops
  `src`. The public type and runtime API is byte-identical — no source change, patch bump only.

  Fixes the `dekimu-packages` Release-CI block: consumers previously resolved these packages'
  types to raw `.ts` source, which forced `tsc` to descend into them and raised TS5097
  (`.ts` import extension) plus TS2305 (cross-version source skew). Shipping `dist`+`.d.ts`
  eliminates both — proven 2026-06-03: `dekimu-packages` workspaces typecheck goes from
  412×TS5097 + 19×TS2305 to 0 of each.

  `aar-tsl` is intentionally excluded (pre-existing `fast-xml-parser` declaration debt; nothing
  depends on it). Consumer apps keep their `transpilePackages` entries — they become harmless
  no-ops, and removing them is a separate, individually-verified pass.

- Updated dependencies [e365570]
  - @dekimuhq/anchors-envelope@0.18.1
  - @dekimuhq/did-web-resolver@0.3.1

## 0.1.3

### Patch Changes

- Updated dependencies [7c4329d]
  - @dekimuhq/anchors-envelope@0.18.0

## 0.1.2

### Patch Changes

- Updated dependencies [a054911]
- Updated dependencies [a4aee8f]
  - @dekimuhq/anchors-envelope@0.17.0

## 0.1.1

### Patch Changes

- Align `@dekimuhq/anchors-envelope` dependency range to `^0.16.0` across all remaining families. These packages pinned `^0.13.0`, which cannot resolve the published envelope `0.16.0` (caret on a 0.x minor) — leaving the dependency range unsatisfiable for downstream consumers. Envelope 0.16.0 is additive (adds the mandate-aware `TsaState` type), so this is a metadata-only alignment with no behavior change.

## 0.1.0 — unreleased

Initial release. Cross-issuer interop Phase B per
plan §2 (internal design record, not published).

- `TrustedIssuerListV1` wire-format types.
- `fetchTrustedIssuers` + `verifyTrustedIssuersList` over JCS-canonical Ed25519.
- `TrustedIssuersSourceFromList` — concrete `TrustedIssuersSource` for `verifyIssuerKey`.
- `verifyHashChain` — append-only chain verification across published lists.
- `BOOTSTRAP_PUBLISHER_KEY` — pinned SPKI fingerprint for first-load trust anchor.
- `makeDefaultTrustedIssuersSource` — wire helper that bundles fetch + verify + source.

Test floor: 99 passing.
