---
"@thomasfosterau/effect-auth": patch
---

`OrganizationService.setDefaultRole` (and `PATCH /organizations/:id` with `defaultRole`) now requires the actor to hold every permission of the role, as every other grant does: a `role:manage` holder could otherwise make `owner` the default and gain it through JIT or SCIM. `removeMember` ranks a deactivated member by the role they would return to, so an admin can no longer remove a deactivated owner. `OrganizationStore.createMember` must refuse a second membership for one `(organizationId, userId)`; `organizationStoreConformance` checks it.
