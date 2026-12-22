---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider supports pairwise subjects and the `claims` request parameter.

- `OidcProviderConfig.pairwiseSubjects: { secret }` (at least 32 bytes, kept for good: a new one changes every `sub`) gives each client sector its own `sub` for a user, in ID tokens, userinfo and introspection. Off by default. Turning it on changes the `sub` existing clients see. Clients whose redirect URIs span hosts can share a sector with `sector_identifier_uri` (`sectorIdentifierUri`). `verifyAccessToken` still answers your own user id.
- `claims` asks for single claims in the ID token or userinfo, limited to the scopes the client may request and covered by consent. A requested `sub` that is not the signed-in user, or an essential `acr` that is not met, asks for one more sign-in and then answers `login_required` or `unmet_authentication_requirements`.
- **Breaking, for your own stores:** persist the new optional `claims` (`{ idToken, userinfo }`) on `OidcCodeStore` and `OidcTokenStore` records, and `sectorIdentifierUri` on `OidcClientStore` clients. The code and token conformance suites check `claims`. Records without them keep working.
- **Breaking, if you build the provider with `OidcProvider.make`:** it now requires `Mac` too.
