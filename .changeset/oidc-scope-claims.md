---
"@thomasfosterau/effect-auth": minor
---

**Breaking for OIDC clients that read `email` or `name` from the ID token:** the provider's ID tokens no longer carry the claims of the `profile` and `email` scopes when an access token is issued too, as OpenID Connect Core §5.4 has it. Clients read them from userinfo, or ask for them in the ID token with the `claims` parameter. Set `idTokenScopeClaims: true` on the provider to keep the old behaviour.

`OidcProviderConfig.profileClaims` maps a user to the other `profile` claims (`given_name`, `preferred_username`, `locale` and so on), and may replace `name` and `picture`. The mapped claims are listed in `claims_supported` and can be asked for by name.
