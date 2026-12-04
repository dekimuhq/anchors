---
"@dekimuhq/anchors-envelope": minor
---

**Security (GHSA-7g2r-pq22-cf34): `verifyTsa` now validates the certificate path from the CMS signer to the pinned anchor.**

Before this release `verifyTsa` accepted an RFC 3161 token whenever a pinned trust anchor appeared *anywhere* in the token's embedded certificate set and each adjacent pair of embedded certificates chained. Nothing tied that chain to the CMS signer or required it to end at the anchor, so a token signed by any key, with the pinned root placed at index 0 of the set, verified as `tsa_verified` with a genTime the signer chose. Every caller that relies on `verifyTsa` (directly or through a family verifier's TSA step) should upgrade.

What `verifyTsa` checks now:
- The signer is the embedded certificate matching both the SignerInfo `sid` and the signed ESS signing-certificate attribute (v1 or v2). signedAttrs and that attribute are now required, as RFC 3161 §2.4.1 / RFC 5652 §5.3 already demand.
- A path is built from that signer, each link verified under its issuer's key, every non-anchor issuer a CA, ending at a pinned anchor. The anchor's catalog certificate can terminate the path, so tokens that omit the root still verify.
- The signer certificate carries exactly one extended key usage, `id-kp-timeStamping`, marked critical (RFC 3161 §2.3) → otherwise the new reason `tsa_signer_not_timestamping`.
- Every certificate on the path is within its validity period at genTime → otherwise the new reason `tsa_cert_not_valid`.

`TsaReason` gains `tsa_signer_not_timestamping` and `tsa_cert_not_valid`. `tsa_signature_invalid` stays in the union but is no longer returned: a broken link now means no path, reported as `tsa_unrecognised_anchor`. Tokens from real RFC 3161 TSAs (FreeTSA included) are unaffected. Revocation, name constraints and path-length constraints remain unchecked.
