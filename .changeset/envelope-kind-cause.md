---
"@dekimuhq/anchors-envelope": minor
---

The family verify pipeline now rejects a receipt whose `kind` or `cause` is not one the envelope format defines (`kind_invalid`, `cause_invalid`), even when its signature is valid. Receipts that omit the fields or set them to `null` verify as before. Minting with such a value now throws. A value added to either enum later is rejected by verifiers older than the release that adds it.
