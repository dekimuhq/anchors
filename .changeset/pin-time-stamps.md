---
"@dekimuhq/anchors-transparency": minor
---

`makeInclusionProofEffectiveTime` accepts RFC 3161 tokens on a pinned checkpoint. A token in `PinnedCheckpoint.tsaTokens` that verifies against `tsaAnchors` can move the bound from `witnessedAt` back to the token's time plus a 5-minute margin. Tokens count only on pins witnessed before `tsaPinnedBefore`, and are refused when dated more than 5 minutes ahead of the verifier's clock. Unset options change nothing. TSA revocation is not checked.
