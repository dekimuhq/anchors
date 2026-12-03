---
"@dekimuhq/anchors-cli": minor
---

Breaking exit-code change (audit C-9). `anchors verify` no longer exits 0 for a receipt whose issuer it cannot establish. New exit code 3 means every signature verifies but at least one receipt was only self-certified (no `--trusted-keys`) or matched only an unbound legacy fingerprint entry. Exit 0 now requires a `--trusted-keys` entry `{ "key": "ed25519:<b64url>", "iss": "<issuer>" }` whose key matches the receipt's `iss_key` and whose `iss` equals the receipt's `iss`; a key trusted only for another issuer exits 1. Bare fingerprint strings in the trusted-keys file are still accepted but unbound (exit 3); any other entry shape exits 2. Human lines gain `issuer=<bound|unbound|self-certified|mismatch|untrusted>`; `--json` gains `issuer_established` and a per-outcome `issuer_binding`. Migration: change each fingerprint to `{ "key": "<fingerprint>", "iss": "<issuer>" }`, and treat exit 3 as "signature only" in scripts.
