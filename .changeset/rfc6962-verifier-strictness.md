---
"@dekimuhq/anchors-transparency": patch
---

RFC 6962 verifiers now match RFC 9162 §2.1.3.2 / §2.1.4.2 exactly, cross-checked against the transparency-dev/merkle test vectors (196 inclusion and consistency cases, now part of the test suite). `verifyInclusionProof` rejects audit paths that are too short or too long, and any hash that is not 32 bytes. `verifyConsistencyProof` returns `false` instead of throwing on an empty proof, always rejects an old tree size of 0 (previously accepted unconditionally; a check against the empty tree proves nothing), and rejects roots or proof hashes that are not 32 bytes. Index and size arithmetic no longer truncates to 32 bits, so trees beyond 2^31 leaves verify correctly. Valid proofs for 0 < first verify exactly as before.
