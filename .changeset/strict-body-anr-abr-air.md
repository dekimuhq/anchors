---
"@dekimuhq/anr": minor
"@dekimuhq/abr": minor
"@dekimuhq/air": minor
---

BREAKING: `verifyReceipt` now checks the receipt body. A signed receipt whose body the spec does not allow is refused with `body_invalid:<errors>`, and the factory mint path refuses to issue one. Before, any object passed.

`mintAnrV2` and `mintAirV2` now throw on such a body instead of signing it.

`breach.cra.art14` phase reports are accepted: `verifyAbrBody` and `mintAbrV2` allow `notification_phase` under that profile as well as NIS2, as the ABR spec requires.
