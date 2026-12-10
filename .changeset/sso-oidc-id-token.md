---
"@thomasfosterau/effect-auth": minor
---

OIDC SSO connections with a `userInfoEndpoint` and a `jwksEndpoint` now send a `nonce`, verify an `id_token` the IdP returns (signature, issuer, audience, expiry, nonce) and refuse a userinfo answer naming another subject. Where an `OAuthAccountStore` is provided, SSO links each OIDC subject to its user per connection: a linked subject signs in as its user after an address change, and a new subject cannot take over an account the connection already links to another. `OAuthProviderConfig` gains `verifyReturnedIdToken` for the same check on any provider with a userinfo endpoint.
