---
"@dekimuhq/anchors-envelope": minor
---

Status lists now need a signed `validUntil`. A list without one, with one that is not after `validFrom`, or more than 300 s past it is rejected (`list_validUntil_missing`, `list_validUntil_invalid`, `list_expired`), also from cache. **Breaking for publishers:** add `validUntil` and re-sign before it passes, also when no bit changed.
