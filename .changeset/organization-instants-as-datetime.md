---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": patch
---

Organization, SCIM and SSO connection records now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`.

Breaking: these fields change type from `number` to `DateTime.Utc`.

- `Organization.createdAt`; `Member.createdAt`; `Invitation.createdAt` / `expiresAt` / `sentAt`; `Team.createdAt` / `updatedAt`; `TeamMember.createdAt`; `OrgRole.createdAt` / `updatedAt`; `OrganizationDomain.createdAt` / `verifiedAt`.
- `ScimConnection.createdAt` / `lastUsedAt`; `ScimUserResource` and `ScimGroupResource` `createdAt` / `updatedAt`.
- `OidcSsoProvider.createdAt` and `SamlSsoProvider.createdAt`.

A store implemented outside this package converts at its boundary (`DateTime.makeUnsafe(ms)` in, `DateTime.toEpochMillis` out). Stored data and wire formats are unchanged: `./sql` and the drizzle stores keep their columns, the JSON:API resources keep epoch milliseconds, and SCIM `meta` keeps its ISO timestamps.
