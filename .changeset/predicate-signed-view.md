---
"@dekimuhq/anchors-envelope": minor
---

**Security (GHSA-gj9j-8qg5-h6g4): a predicate is evaluated against what the signature covers.**

`checkPredicate` evaluated the signed `predicate` against the received envelope, not against what was signed. So it could read `anchor`, `tsa`, `incl`, `sig`, `countersig` and `sig2`, which can change after signing, and re-encoding a signed string between Unicode NFC and NFD could change the verdict without breaking the signature. It now evaluates against the parsed pre-signature form: `anchor`, `sig`, `countersig` and `tsa` read as `null`, `incl` and `sig2` are absent, and every string is NFC. A predicate that depended on a signed-out value, or on a non-NFC form, no longer sees it.
