# Changelog

## 0.2.7

### Patch Changes

- Updated dependencies [1caf3d4]
  - @dekimuhq/action@0.8.0
  - @dekimuhq/anchors@0.12.14

## 0.2.6

### Patch Changes

- Updated dependencies [9910ecf]
  - @dekimuhq/anchors-envelope@0.32.0
  - @dekimuhq/action@0.7.5
  - @dekimuhq/compliance@0.1.8
  - @dekimuhq/grounding@0.1.8
  - @dekimuhq/guard@0.1.8
  - @dekimuhq/anchors@0.12.13
  - @dekimuhq/quality@0.1.8
  - @dekimuhq/redaction@0.1.8
  - @dekimuhq/screening@0.1.6
  - @dekimuhq/trace@0.2.8

## 0.2.5

### Patch Changes

- Updated dependencies [a5097de]
  - @dekimuhq/anchors-envelope@0.31.0
  - @dekimuhq/action@0.7.4
  - @dekimuhq/compliance@0.1.7
  - @dekimuhq/grounding@0.1.7
  - @dekimuhq/guard@0.1.7
  - @dekimuhq/anchors@0.12.11
  - @dekimuhq/quality@0.1.7
  - @dekimuhq/redaction@0.1.7
  - @dekimuhq/screening@0.1.5
  - @dekimuhq/trace@0.2.7

## 0.2.4

### Patch Changes

- Updated dependencies [3482cc3]
- Updated dependencies [a0a3c02]
  - @dekimuhq/anchors-envelope@0.30.0
  - @dekimuhq/action@0.7.3
  - @dekimuhq/compliance@0.1.6
  - @dekimuhq/grounding@0.1.6
  - @dekimuhq/guard@0.1.6
  - @dekimuhq/anchors@0.12.10
  - @dekimuhq/quality@0.1.6
  - @dekimuhq/redaction@0.1.6
  - @dekimuhq/screening@0.1.4
  - @dekimuhq/trace@0.2.6

## 0.2.3

### Patch Changes

- Updated dependencies [95e6b52]
  - @dekimuhq/anchors-envelope@0.29.0
  - @dekimuhq/grounding@0.1.5
  - @dekimuhq/action@0.7.2
  - @dekimuhq/compliance@0.1.5
  - @dekimuhq/guard@0.1.5
  - @dekimuhq/anchors@0.12.9
  - @dekimuhq/quality@0.1.5
  - @dekimuhq/redaction@0.1.5
  - @dekimuhq/screening@0.1.3
  - @dekimuhq/trace@0.2.5

## 0.2.2

### Patch Changes

- Updated dependencies [4bafbec]
- Updated dependencies [a5e31c6]
- Updated dependencies [c8ace32]
  - @dekimuhq/anchors-envelope@0.28.0
  - @dekimuhq/action@0.7.1
  - @dekimuhq/compliance@0.1.4
  - @dekimuhq/grounding@0.1.4
  - @dekimuhq/guard@0.1.4
  - @dekimuhq/anchors@0.12.8
  - @dekimuhq/quality@0.1.4
  - @dekimuhq/redaction@0.1.4
  - @dekimuhq/screening@0.1.2
  - @dekimuhq/trace@0.2.4

## 0.2.1

### Patch Changes

- c23b881: Route every registered claim type. `anchors verify` answered `unknown_claim_type` for
  action, quality, guard, grounding, trace, redaction, compliance and screening receipts.
  - @dekimuhq/anchors@0.12.7

## 0.2.0

### Minor Changes

- ded90ea: Breaking exit-code change (audit C-9). `anchors verify` no longer exits 0 for a receipt whose issuer it cannot establish. New exit code 3 means every signature verifies but at least one receipt was only self-certified (no `--trusted-keys`) or matched only an unbound legacy fingerprint entry. Exit 0 now requires a `--trusted-keys` entry `{ "key": "ed25519:<b64url>", "iss": "<issuer>" }` whose key matches the receipt's `iss_key` and whose `iss` equals the receipt's `iss`; a key trusted only for another issuer exits 1. Bare fingerprint strings in the trusted-keys file are still accepted but unbound (exit 3); any other entry shape exits 2. Human lines gain `issuer=<bound|unbound|self-certified|mismatch|untrusted>`; `--json` gains `issuer_established` and a per-outcome `issuer_binding`. Migration: change each fingerprint to `{ "key": "<fingerprint>", "iss": "<issuer>" }`, and treat exit 3 as "signature only" in scripts.

### Patch Changes

- Updated dependencies [ed4f1c0]
  - @dekimuhq/anchors-envelope@0.27.1
  - @dekimuhq/anchors@0.12.6

## 0.1.4

### Patch Changes

- Updated dependencies [0d50794]
  - @dekimuhq/anchors-envelope@0.27.0
  - @dekimuhq/anchors@0.12.4

## 0.1.3

### Patch Changes

- 2b31383: Installed as a bin (`npx @dekimuhq/anchors-cli`, `node_modules/.bin/anchors`), the CLI exited 0 without doing anything: its entry check compared the symlinked `argv[1]` to its own file URL. It now compares real paths, and a test runs the built CLI through a symlink.

## 0.1.2

### Patch Changes

- First release from the public `dekimuhq/anchors` repository: package metadata now points at it (`repository`, `homepage`, `bugs`), `publishConfig.access` is `public`, `engines.node` is declared as `>=24.6.0`, and every tarball ships a README and the Apache-2.0 LICENSE. No API changes.
- Updated dependencies
  - @dekimuhq/anchors-envelope@0.26.2
  - @dekimuhq/anchors@0.12.3

## 0.1.1

### Patch Changes

- 28c64ff: Re-sync internal dependency ranges so npm links the workspace instead of fetching stale published copies.

  Five internal 0.x carets could not admit their own workspace version (`^0.6.6` cannot match `0.7.0`), so npm resolved those packages from the registry, and those older tarballs pinned `@dekimuhq/anchors-envelope@^0.18.1` — materialising envelope 0.18.x in nested `node_modules` where `cli` then compiled against it. Every `anchors-envelope` range is now `^0.26.1` (the published version, matching the workspace source), and the five broken internal pins admit their workspace versions.

  This removes the root cause of the nesting, so the root `postinstall` rm -rf and the explicit `npm run postinstall` step in `anchors-ci.yml` are both deleted — the workaround was masking the drift that created it.

- Updated dependencies [28c64ff]
  - @dekimuhq/anchors@0.12.2

## 0.1.0

- Initial release: `anchors verify <file>` offline verifier dispatching by claim_type across all 14 Anchored Receipts families; self-certifying + trusted-keys modes; JSON output.
