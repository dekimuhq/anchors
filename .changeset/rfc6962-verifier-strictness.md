---
"@dekimuhq/anchors-transparency": patch
---

RFC 6962 verifiers now match RFC 9162 §2.1.3.2 / §2.1.4.2 exactly, cross-checked against the transparency-dev/merkle test vectors (196 inclusion and consistency cases, now part of the test suite). `verifyInclusionProof` rejects audit paths that are too short or too long, and any hash that is not 32 bytes. `verifyConsistencyProof` returns `false` instead of throwing on an empty proof, rejects a non-empty proof when the old tree is empty, and rejects roots or proof hashes that are not 32 bytes. Valid proofs verify exactly as before.
