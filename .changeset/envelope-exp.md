---
"@dekimuhq/anchors-envelope": minor
---

`buildVerifyReceipt` (and so every family's `verifyReceipt`) now rejects a receipt whose signed `exp` precedes the verification instant: `signature_valid: false`, `reason: "expired"`. New option `verificationTime` sets that instant; it defaults to now.
