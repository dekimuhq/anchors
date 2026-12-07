---
"@dekimuhq/anchors-trusted-issuers": major
---

Pin the new publisher key `ed25519:UnqkDPf5JqjrREQ_rGTzvtTKMg2gPiVAf7KEGwrygGU` as `BOOTSTRAP_PUBLISHER_KEY`. The previous key's seed could not be recovered, so lists from v5 on are signed by the new key and 1.x verifiers will reject them as `publisher_key_mismatch`. Upgrade to 2.0.0; see ROTATIONS.md.
