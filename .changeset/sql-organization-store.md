---
"@thomasfosterau/effect-auth": minor
---

`./sql` stores organizations. `OrganizationStoreLayer` (organizations, members, invitations, teams, team members and custom roles) joins `layer`, and `OrganizationDomainStoreLayer` (domain claims, with a partial unique index that allows one verified claim per domain) is exported beside it, outside `layer`. `schemaStatements` gains `auth_organizations`, `auth_organization_members`, `auth_organization_invitations`, `auth_teams`, `auth_team_members`, `auth_organization_roles` and `auth_organization_domains`, so `migrate` and the Alchemy `AuthSchema` resources create them on the next deploy. An app that provided its own `OrganizationStore` beside `layer` now has two in the merge; keep only one.

`./testing` adds `organizationDomainStoreConformance`, and `organizationStoreConformance` now covers the whole contract: organizations by id and slug, membership and invitation lists, team lists, and `deleteOrganization`'s cascade.
