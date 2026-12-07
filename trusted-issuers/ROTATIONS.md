# Publisher key rotations

Every change to `BOOTSTRAP_PUBLISHER_KEY` is a MAJOR version of this package and gets an entry here.

| Key | Pinned in | Retired | Lists signed |
|---|---|---|---|
| `ed25519:1xTV4r0WgqzcrRy-A-JPJBdQPleWUReSxfRO9x9Yifk` | 1.0.0 (genesis, 2026-07-17) | 2026-12-07 | v1 to v4 |
| `ed25519:UnqkDPf5JqjrREQ_rGTzvtTKMg2gPiVAf7KEGwrygGU` | 2.0.0 (2026-12-07) | n/a | v5 onwards |

## 2026-12-07: key 1 to key 2

- **Why:** the private seed of key 1 could not be recovered, so lists could no longer be renewed. This is a loss-of-key rotation, not a compromise: there is no evidence anyone else held the seed.
- **Continuity:** list v5 is signed by key 2, carries the same issuer set as v4 and links to it by `previous_sha256`. Chain replay (`version` + 1, hash link) accepts v4 to v5; it does not check key continuity, because the old key could not sign a handover.
- **No overlap window:** a 90-day overlap needs the old key to sign. It was not possible, so verifiers must move to 2.0.0 with the new pin. Verifiers still on 1.x see a v5 list as `publisher_key_mismatch` and must not trust it.
- **What to do:** upgrade to `@dekimuhq/anchors-trusted-issuers` 2.0.0. If you pin the key yourself, pin key 2 from this file and confirm it against the list served at `https://verify.dekimu.com/.well-known/dekimu-trusted-issuers.json`.
- **Custody:** the key 2 seed is sealed to the operator's escrow recipients when it is created, never printed, and held in a branch-restricted CI environment.
