---
"@dekimuhq/alr-profiles": patch
"@dekimuhq/anchors-envelope": patch
---

`aiact.art53.gpai-training` now requires `tsa_verified`; a present but unverified
`tsa` block no longer satisfies it (GHSA-gr8f-jpq3-c3rr). `trustedLogs` is
documented as a filter on an unsigned field, not a security control.
