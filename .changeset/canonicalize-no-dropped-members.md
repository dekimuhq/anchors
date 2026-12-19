---
"@dekimuhq/anchors-envelope": minor
"@dekimuhq/apr": minor
---

**Security (GHSA-7fmr-ffc2-3x9c): `canonicalize` refuses object members it used to drop.**

Two member shapes vanished from the canonical bytes while staying in the parsed object: an own `__proto__` key (as `JSON.parse` creates it), and the second of two keys that are equal after NFC normalization. A signature over the canonical bytes therefore did not cover them, so a `"__proto__": {…}` member, or an NFD twin of a signed NFC key, could be added to a signed body without breaking verification.

`canonicalize` now throws on both shapes at any depth. Signing such a value fails, and `verifyEnvelopeSignature` returns `false` for an envelope that contains one. Neither shape is ever serialized, so every input that canonicalized before produces the same bytes now; only inputs that silently lost a member change, from "dropped" to "refused". The same fix applies to the APR v=1 copy in `@dekimuhq/apr`.
