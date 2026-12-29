---
"@dekimuhq/anchors-envelope": minor
---

The family verify pipeline now rejects a receipt whose `kind` or `cause` is not one the envelope format defines (`kind_invalid`, `cause_invalid`), even when its signature is valid. Receipts that omit the fields or set them to `null` verify as before.
