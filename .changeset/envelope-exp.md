---
"@dekimuhq/anchors-envelope": minor
"@dekimuhq/anchors-vc": minor
"@dekimuhq/grounding": patch
---

`buildVerifyReceipt` (and so every family's `verifyReceipt`) and `verifyCredential` now reject a receipt whose signed `exp` precedes the verification instant, with reason `expired`. An `exp` that is not an ISO 8601 date-time with a zone counts as expired, and minting one now throws. New option `verificationTime` sets the instant; it defaults to now. Consumers that pin this package through an npm `overrides` entry must raise the pin to get the check.
