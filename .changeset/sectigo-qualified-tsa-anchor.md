---
"@dekimuhq/anchors-envelope": patch
---

Ship a trust-anchor catalog for the Sectigo qualified TSA (`data/sectigo-qualified-trust-anchor.json`, CA R35, pinned by SHA-256). Opt-in: pass it to `loadTrustAnchors` alongside the default FreeTSA catalog. `defaultTrustAnchorPath()` is unchanged.
