---
"@dekimuhq/action": minor
---

`mintActionV2` accepts `sig2` and `sigMinAlg`, so action receipts can be issued with a second ML-DSA-65 signature next to Ed25519. Receipts minted without them are unchanged.
