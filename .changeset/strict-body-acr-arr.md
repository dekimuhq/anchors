---
"@dekimuhq/anchors-envelope": minor
"@dekimuhq/acr": minor
"@dekimuhq/arr": minor
---

BREAKING: `verifyReceipt` now checks the ACR and ARR receipt body. A signed receipt whose body the spec does not allow is refused with `body_invalid:<errors>`, and mint refuses to issue one. Before, any object passed.

For ACR this includes recomputing `field_root`. For ARR `field_root` is checked for form only (disclosable receipts carry a different tree), and `profile_attributes` accepts only the keys the spec lists, with readable dates.

`body_schema.validate` (and `validateBody`) now receive `{ claim_type }` as a second argument, and mint validates the body after selecting the claim type.
