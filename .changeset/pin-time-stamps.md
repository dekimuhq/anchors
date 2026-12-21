---
"@dekimuhq/anchors-transparency": minor
---

`makeInclusionProofEffectiveTime` accepts RFC 3161 tokens on a pinned checkpoint. `PinnedCheckpoint.tsaTokens` plus the `tsaAnchors` option give the earliest bound over `witnessedAt` and the tokens that verify over the checkpoint body; tokens dated more than 5 minutes ahead of the verifier's clock are refused. `witnessedAt` is now optional, so a pin can rest on tokens alone. TSA revocation is not checked.
