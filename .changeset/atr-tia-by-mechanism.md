---
"@dekimuhq/atr": minor
---

`checkTransferValidity` now requires a TIA when the signed arrangement uses SCCs, BCRs or the UK IDTA, whatever profile the caller passes. Before, a transfer with no profile skipped the check and could read as valid.
