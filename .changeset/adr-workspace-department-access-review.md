---
"@dekimuhq/adr": minor
"@dekimuhq/adr-profiles": minor
---

New ADR profile `workspace.department-access-review` — additive 8th v1 profile.

Records that one person completed an access review of one workspace department: how many rows they kept and how many they removed. It is the issuer's record that the reviewer completed a review, not proof the list was complete or that a removal took effect, and it carries opaque ids and counts only (no names, emails or member lists).

- `@dekimuhq/adr-profiles`: new `workspace.department-access-review` id on the `AdrProfile` union + `validateWorkspaceDepartmentAccessReview` / `validateWorkspaceDepartmentAccessReviewProfile`.
- `@dekimuhq/adr`: id registered in `ADR_PROFILES` + the family `profiles` map, so `isAdrProfile` accepts it.

Grant-only. Constraints are a closed key set: `workspace_id`, `department_key` (lowercase slug, not a closed enum), `reviewer_id` (a person, never `system`; equals `agent.agent_id`), `reviewer_role` (`owner | admin | member`), `kept`, `removed`, `total` (integers, `total = kept + removed`, `total >= 1`), `effective_at`. Additive: every existing ADR receipt verifies byte-equal.
