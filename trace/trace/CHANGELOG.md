# @dekimuhq/trace

## 0.2.9

### Patch Changes

- 56285fc: The span cycle check now takes linear time in the number of spans.

## 0.2.8

### Patch Changes

- Updated dependencies [9910ecf]
  - @dekimuhq/anchors-envelope@0.32.0
  - @dekimuhq/anchors-disclosure@0.3.7
  - @dekimuhq/trace-profiles@0.2.8

## 0.2.7

### Patch Changes

- Updated dependencies [a5097de]
  - @dekimuhq/anchors-envelope@0.31.0
  - @dekimuhq/anchors-disclosure@0.3.6
  - @dekimuhq/trace-profiles@0.2.7

## 0.2.6

### Patch Changes

- Updated dependencies [3482cc3]
- Updated dependencies [a0a3c02]
  - @dekimuhq/anchors-envelope@0.30.0
  - @dekimuhq/anchors-disclosure@0.3.5
  - @dekimuhq/trace-profiles@0.2.6

## 0.2.5

### Patch Changes

- Updated dependencies [95e6b52]
  - @dekimuhq/anchors-envelope@0.29.0
  - @dekimuhq/anchors-disclosure@0.3.4
  - @dekimuhq/trace-profiles@0.2.5

## 0.2.4

### Patch Changes

- Updated dependencies [4bafbec]
- Updated dependencies [a5e31c6]
- Updated dependencies [c8ace32]
  - @dekimuhq/anchors-envelope@0.28.0
  - @dekimuhq/anchors-disclosure@0.3.3
  - @dekimuhq/trace-profiles@0.2.4

## 0.2.3

### Patch Changes

- Updated dependencies [0d50794]
  - @dekimuhq/anchors-envelope@0.27.0
  - @dekimuhq/anchors-disclosure@0.3.2
  - @dekimuhq/trace-profiles@0.2.3

## 0.2.2

### Patch Changes

- `family.meta.spec_path` now points at the public spec (https://github.com/dekimuhq/anchors-spec/tree/main/trace) instead of an unpublished internal path.

## 0.2.1

### Patch Changes

- 28c64ff: Re-sync internal dependency ranges so npm links the workspace instead of fetching stale published copies.

  Five internal 0.x carets could not admit their own workspace version (`^0.6.6` cannot match `0.7.0`), so npm resolved those packages from the registry, and those older tarballs pinned `@dekimuhq/anchors-envelope@^0.18.1` — materialising envelope 0.18.x in nested `node_modules` where `cli` then compiled against it. Every `anchors-envelope` range is now `^0.26.1` (the published version, matching the workspace source), and the five broken internal pins admit their workspace versions.

  This removes the root cause of the nesting, so the root `postinstall` rm -rf and the explicit `npm run postinstall` step in `anchors-ci.yml` are both deleted — the workaround was masking the drift that created it.

- Updated dependencies [dd49239]
- Updated dependencies [28c64ff]
  - @dekimuhq/anchors-disclosure@0.3.0
  - @dekimuhq/trace-profiles@0.2.1
