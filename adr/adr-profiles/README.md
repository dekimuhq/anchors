# `@dekimuhq/adr-profiles`

[![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Profile validators for ADR v1 — 8 profiles: `aiact.art26.deployer`, `aiact.art14.oversight`, `agentops.scoped-delegation`, `gdpr.art28.processor`, `gdpr.dsr.authorised-agent`, `corporate.officer`, `workspace.department-access`, `workspace.department-access-review`.

## `workspace.department-access`

Records that a workspace owner, admin or department admin set one member's access level (`none | read | write | admin`) for one department. Each record is a standalone `grant` event carrying `previous_level`, `new_level`, `reason` (`set | member-removed | role-changed`), the delegator and delegate (opaque ids plus workspace roles), a lowercase-slug `department_key` (an open set, not an enum) and `effective_at`, all inside `scope.constraints`.

- **Access-control record only.** A receipt says an application's permission check was configured a certain way. It is not cryptographic separation: it does not show that data for a department cannot be read by a member who bypasses the application.
- **Opaque ids only, no names or emails.** The validator rejects any id containing `@`, whitespace or dots, and `scope.constraints` is a closed key set. This is a shape check, not a PII detector: use random identifiers, never a person's name.
- Level changes to `none` are `grant` records with `new_level: "none"` (not `revoke`), because `revoke` bodies cannot carry the transition fields. Non-grant events are rejected under this profile.

## `workspace.department-access-review`

Records that one person completed an access review of one department: they were shown a list of members holding a level there and marked each row Keep or Remove. Each record is a standalone `grant` event whose `scope.constraints` carry `reviewer_id` and `reviewer_role` (`owner | admin | member`), three counts (`kept`, `removed`, `total`, with `total = kept + removed`), a lowercase-slug `department_key` and `effective_at`. `agent.agent_id` is the reviewer.

- **The issuer records that the reviewer completed a review, nothing more.** The reviewer does not sign it. It does not prove the list was complete, that each row was checked with care, or that a removal took effect (each removal has its own `workspace.department-access` record). It is not cryptographic separation and not a statement of compliance with any regulation.
- **Counts only.** It names no member who was kept or removed, and `scope.constraints` is a closed key set, so a list cannot ride along there (envelope free-text fields such as `rationale_uri` must not carry personal data either). `total` is at least 1.
- **Opaque ids only, no names or emails**, as for `workspace.department-access`. A review is a person's act: `reviewer_id` may not be `system`. Non-grant events are rejected. `grant` is only the ADR shape: the receipt conveys no authority and delegates nothing to the reviewer.

## Install

```bash
npm install @dekimuhq/adr-profiles
```

## Usage

See the [ADR spec](../../meta/FAMILY-CONSISTENCY.md) for the full profile definitions.

## License

Apache-2.0. See [LICENSE](LICENSE).

