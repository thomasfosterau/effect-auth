---
"@thomasfosterau/effect-auth": minor
---

SSO connection lifecycle:

- `PATCH /sso-providers/:id` (admin-gated) rotates a connection's credentials over HTTP through `SsoService.updateProvider`: an OIDC `clientSecret`, or a SAML connection's whole `idpCertificates` set. The client gains `sso.update`.
- `OrganizationService.deleteOrganization` now removes the organization's SSO and SCIM connections, where `SsoProviderStore` and `ScimConnectionStore` are provided, so no IdP keeps a binding to the deleted id.
