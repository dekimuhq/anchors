---
"@dekimuhq/acr": minor
"@dekimuhq/arr": minor
---

Security: the top-level `verifyReceipt` no longer lets a v=1 receipt (or one with no `v`) bypass the caller's trust inputs. Previously the v=1 path verified the signature against the receipt's own `iss_key` and ignored `resolveKey` and `verifyIssuerTrust`, so a receipt signed by an attacker's key and claiming any `iss` returned `signature_valid: true`. The v=1 path now requires `opts.resolveKey` (fails closed with `v1_requires_key_resolver` without one), requires the resolved key to equal the receipt's `iss_key` (`no_key_resolver` / `v1_iss_key_mismatch`), and honours a supplied `verifyIssuerTrust` (revoked or invalid issuers are refused). **Behaviour break:** callers that verified v=1 receipts without a resolver must now pass one. `verifyReceiptSignature` (ACR) and `verifySingleReceipt` (ARR) are unchanged and remain self-certifying only.
