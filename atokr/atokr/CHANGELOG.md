# Changelog

## 0.3.10

### Patch Changes

- Updated dependencies [9910ecf]
  - @dekimuhq/anchors-envelope@0.32.0
  - @dekimuhq/atokr-profiles@0.3.10

## 0.3.9

### Patch Changes

- fd73d37: With `resolveReceiptById`, `verifyReceipt` now includes the chain walker's hard-invalid reasons in `warnings`. Before, only its warnings were passed through, so a broken chain showed nothing. `signature_valid` is unchanged.

## 0.3.8

### Patch Changes

- Updated dependencies [a5097de]
  - @dekimuhq/anchors-envelope@0.31.0
  - @dekimuhq/atokr-profiles@0.3.8

## 0.3.7

### Patch Changes

- Updated dependencies [3482cc3]
- Updated dependencies [a0a3c02]
  - @dekimuhq/anchors-envelope@0.30.0
  - @dekimuhq/atokr-profiles@0.3.7

## 0.3.6

### Patch Changes

- Updated dependencies [95e6b52]
  - @dekimuhq/anchors-envelope@0.29.0
  - @dekimuhq/atokr-profiles@0.3.6

## 0.3.5

### Patch Changes

- Updated dependencies [4bafbec]
- Updated dependencies [a5e31c6]
- Updated dependencies [c8ace32]
  - @dekimuhq/anchors-envelope@0.28.0
  - @dekimuhq/atokr-profiles@0.3.5

## 0.3.4

### Patch Changes

- Updated dependencies [0d50794]
  - @dekimuhq/anchors-envelope@0.27.0
  - @dekimuhq/atokr-profiles@0.3.4

## 0.3.2

### Patch Changes

- `family.meta.spec_path` now points at the public spec (https://github.com/dekimuhq/anchors-spec/tree/main/atokr) instead of an unpublished internal path.

## 0.3.1

### Patch Changes

- 28c64ff: Re-sync internal dependency ranges so npm links the workspace instead of fetching stale published copies.

  Five internal 0.x carets could not admit their own workspace version (`^0.6.6` cannot match `0.7.0`), so npm resolved those packages from the registry, and those older tarballs pinned `@dekimuhq/anchors-envelope@^0.18.1` — materialising envelope 0.18.x in nested `node_modules` where `cli` then compiled against it. Every `anchors-envelope` range is now `^0.26.1` (the published version, matching the workspace source), and the five broken internal pins admit their workspace versions.

  This removes the root cause of the nesting, so the root `postinstall` rm -rf and the explicit `npm run postinstall` step in `anchors-ci.yml` are both deleted — the workaround was masking the drift that created it.

- Updated dependencies [28c64ff]
  - @dekimuhq/atokr-profiles@0.3.1

## 0.2.4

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
  - @dekimuhq/atokr-profiles@0.2.4

## 0.2.3

### Patch Changes

- Updated dependencies [7c4329d]
  - @dekimuhq/anchors-envelope@0.18.0
  - @dekimuhq/atokr-profiles@0.2.3

## 0.2.2

### Patch Changes

- Updated dependencies [a054911]
- Updated dependencies [a4aee8f]
  - @dekimuhq/anchors-envelope@0.17.0
  - @dekimuhq/atokr-profiles@0.2.2

## 0.2.1

### Patch Changes

- Align `@dekimuhq/anchors-envelope` dependency range to `^0.16.0` across all remaining families. These packages pinned `^0.13.0`, which cannot resolve the published envelope `0.16.0` (caret on a 0.x minor) — leaving the dependency range unsatisfiable for downstream consumers. Envelope 0.16.0 is additive (adds the mandate-aware `TsaState` type), so this is a metadata-only alignment with no behavior change.
- Updated dependencies
  - @dekimuhq/atokr-profiles@0.2.1

## 0.2.0

### Minor Changes

- c2f423e: feat: add qts_attestation_hash cross-sibling QTS upgrade field

### Patch Changes

- @dekimuhq/atokr-profiles@0.2.0

## 0.1.0

Initial release of `@dekimuhq/atokr-verifier`.

- ATokR v1 receipt verification via `verifyReceipt()`.
- 4 event types: `token.issued`, `token.redeemed`, `token.revoked`, `token.rotated`.
- 5 profile validators via `@dekimuhq/atokr-profiles`.
- Chain walker for per-token chains + rotation tree validation.
- Status List 2021 consumer (slot 13).
