---
"@dekimuhq/did-web-resolver": minor
"@dekimuhq/anchors-trusted-issuers": major
---

**Breaking.** A listed issuer is now `valid_trusted` only for what its entry covers and only while the list is valid. Accept a receipt as trusted on `outcome === "valid_trusted"`; `matched_record` (and `trusted_issuer_record` in verify results) is also set on some `valid_untrusted` results.

- `families` is matched against the receipt's `claim_type`: a noun (`consent`) or a full claim type (`ar.consent.v1`). Family acronyms (`acr`) no longer match. Anything else is `valid_untrusted`, reason `issuer_not_scoped`. `verifyIssuerKey` takes the new `claim_type` option; `makeVerifyIssuerTrust` reads it from the envelope and takes `effectiveTime` only as a callback.
- A record now carries `list_valid_until`. Past it the issuer is `valid_untrusted` (`issuer_list_expired`) unless `effectiveTime` proves the receipt existed before. A custom `TrustedIssuersSource` must set it: a date, or `null` for a list with no expiry. Left unset, the issuer is not trusted (`issuer_list_expiry_unknown`).
- `TrustedIssuersSource.lookup` takes a third argument. Without `expiryAware`, the trusted-issuers sources return null for a non-revoked issuer on an expired list.
- `@dekimuhq/anchors-trusted-issuers` now takes `@dekimuhq/did-web-resolver` as a peer dependency, 0.6.0 or later: older resolvers do not check scope.
- Fixed: an unreadable `revoked_at`, or a second live entry for a revoked `iss`, no longer reads as trusted.
- Otherwise revocation is unchanged. `profiles_pinned` is still not enforced. The ACR and ARR v1 verifiers do not surface `valid_untrusted`.
