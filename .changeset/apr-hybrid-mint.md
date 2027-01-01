---
"@dekimuhq/apr": minor
---

`mintAprV2` accepts `sig2` and `sigMinAlg`, so APR can be issued with a second ML-DSA-65 signature next to Ed25519. Receipts minted without them are unchanged.
