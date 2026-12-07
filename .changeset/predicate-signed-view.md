---
"@dekimuhq/anchors-envelope": minor
---

**Security (GHSA-gj9j-8qg5-h6g4): a predicate is evaluated against what the signature covers.**

`checkPredicate` evaluated the signed `predicate` against the received envelope, so it could read `anchor`, `tsa`, `incl`, `sig`, `countersig` and `sig2`, which can change after signing. It now evaluates against the pre-signature view, exported as `signedView`: `anchor`, `sig`, `countersig` and `tsa` read as `null`, `incl` and `sig2` are absent. A predicate that depended on one of those values no longer sees it.
