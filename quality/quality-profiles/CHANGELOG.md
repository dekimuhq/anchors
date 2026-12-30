# @dekimuhq/quality-profiles

## 0.1.8

### Patch Changes

- Updated dependencies [9910ecf]
  - @dekimuhq/anchors-envelope@0.32.0

## 0.1.7

### Patch Changes

- Updated dependencies [a5097de]
  - @dekimuhq/anchors-envelope@0.31.0

## 0.1.6

### Patch Changes

- Updated dependencies [3482cc3]
- Updated dependencies [a0a3c02]
  - @dekimuhq/anchors-envelope@0.30.0

## 0.1.5

### Patch Changes

- Updated dependencies [95e6b52]
  - @dekimuhq/anchors-envelope@0.29.0

## 0.1.4

### Patch Changes

- Updated dependencies [4bafbec]
- Updated dependencies [a5e31c6]
- Updated dependencies [c8ace32]
  - @dekimuhq/anchors-envelope@0.28.0

## 0.1.3

### Patch Changes

- Updated dependencies [0d50794]
  - @dekimuhq/anchors-envelope@0.27.0

## 0.1.2

### Patch Changes

- First release from the public `dekimuhq/anchors` repository: package metadata now points at it (`repository`, `homepage`, `bugs`), `publishConfig.access` is `public`, `engines.node` is declared as `>=24.6.0`, and every tarball ships a README and the Apache-2.0 LICENSE. No API changes.
- Updated dependencies
  - @dekimuhq/anchors-envelope@0.26.2

## 0.1.1

### Patch Changes

- 28c64ff: Re-sync internal dependency ranges so npm links the workspace instead of fetching stale published copies.

  Five internal 0.x carets could not admit their own workspace version (`^0.6.6` cannot match `0.7.0`), so npm resolved those packages from the registry, and those older tarballs pinned `@dekimuhq/anchors-envelope@^0.18.1` — materialising envelope 0.18.x in nested `node_modules` where `cli` then compiled against it. Every `anchors-envelope` range is now `^0.26.1` (the published version, matching the workspace source), and the five broken internal pins admit their workspace versions.

  This removes the root cause of the nesting, so the root `postinstall` rm -rf and the explicit `npm run postinstall` step in `anchors-ci.yml` are both deleted — the workaround was masking the drift that created it.

## 0.1.0

Initial release — body types + profile validators for Anchored Quality Receipts (AQR) v1.

- `AQRBody` canonical body shape (`AQROutputBody` | `AQRReleaseBody`), `AQRProfile`, `AQRClaimType`.
- `quality.output` profile validator (`validateQualityOutputProfile`).
- `quality.release` profile validator (`validateQualityReleaseProfile`).
