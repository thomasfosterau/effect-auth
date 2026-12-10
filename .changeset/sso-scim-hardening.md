---
"@thomasfosterau/effect-auth": minor
---

SSO and SCIM hardening:

- An OIDC SSO connection's `clientSecret` reaches `SsoProviderStore` only sealed (`RootSecret.sealerFor("sso-client-secret")`, the connection id as associated data). A plaintext secret stored before still opens and is sealed by the next write. `Sso.make` now needs `Aead` and `Kdf`, which `SsoService.layer` provides.
- `SsoProviderStore` gains required `update` and `delete`; `SsoService` gains `updateProvider` (rotate a client secret or a SAML connection's pinned certificates) and `deleteProvider`, and the HTTP tier `DELETE /sso-providers/:id` (admin-gated; `client.sso.remove`).
- A `provisionedBy` stamp lets an organization's connection sign a user in only while that user is still an active member, and a SCIM token stops resolving once its organization is deleted.
- SCIM `PATCH` `add emails` checks the domain before looking the address up, so an off-domain address answers `400 invalidValue` whether or not another tenant holds it.
- `idpUrlPolicy` also refuses the IPv6 ranges that embed or reach IPv4 (6to4, Teredo, local-use NAT64) and the site-local, documentation and discard ranges. The OIDC `authorizationEndpoint` and the SAML `ssoUrl` are held to it at registration and at every sign-in, and a discovery document must name the issuer it was fetched for.
