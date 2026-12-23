---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-orm": minor
"@thomasfosterau/effect-auth-drizzle": minor
---

`OrganizationService` and `OrganizationStore` are split by concern, so an app implements and mocks only what it uses. Everything stays in `Auth.Organization` (`./Organization`).

**Breaking:**

- `OrganizationService.layer(config)` is now `Auth.Organization.layer(config)`, with the same config. It provides six services; call each method on the one that has it now:
  - `OrganizationService`: create, update, delete, read and list organizations, `setDefaultRole`
  - `MembershipService`: members, their roles, `checkPermission`, `requirePermission`, `requireMembership`
  - `InvitationService`: invitations
  - `TeamService`: teams and team members
  - `OrgRoleService`: custom roles
  - `OrganizationDomainService`: domain claims and `provisionJitMembership`
- `OrganizationStore` keeps the organizations; `MemberStore`, `InvitationStore`, `TeamStore` and `OrgRoleStore` have the rest, with the same methods. Offer an implementation of all of them with `Layer.succeedContext(Auth.Organization.organizationStores(stores))`. An app without teams, custom roles or invitations provides that store's `disabled` layer instead.
- `Auth.Organization.make` is gone; build the layers. `organizationEntityResolver` takes `{ organizations, members, teams }`.
- The span of each method carries its new service's name.

`requirePermission` and `requireMembership` now answer the membership they checked. `MembershipService` also offers the rules the other services apply: `requireGrant`, `requireHolds`, `rolePermissions`, `staticRolePermissions`, `ensureCapacity` and `createMembership`.

The effect-orm, drizzle and core `/sql` layers keep their names and provide all five stores. Over HTTP, an operation answers `404` when the service it needs is not provided.
