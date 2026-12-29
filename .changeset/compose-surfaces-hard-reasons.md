---
"@dekimuhq/aar": patch
"@dekimuhq/air": patch
"@dekimuhq/apur": patch
"@dekimuhq/atokr": patch
"@dekimuhq/atr": patch
---

With `resolveReceiptById`, `verifyReceipt` now includes the chain walker's hard-invalid reasons in `warnings`. Before, only its warnings were passed through, so a broken chain showed nothing. `signature_valid` is unchanged.
