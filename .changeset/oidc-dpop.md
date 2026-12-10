---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider now issues DPoP-bound access tokens (RFC 9449) when an `OidcJwtReplayStore` is provided. A token request carrying a `DPoP` proof gets `token_type: "DPoP"` and an access token that `userinfo` accepts only under the `DPoP` scheme with a fresh proof by the same key (`userinfo` takes an optional `OidcTokenPresentation`); a public client's refresh token is bound too. Clients can register `dpop_bound_access_tokens` (trusted clients `dpopBoundAccessTokens`) to be refused tokens without a proof, and discovery advertises `dpop_signing_alg_values_supported`. `OidcToken` gains `jkt` and `OidcClient` `dpopBoundAccessTokens`, which a custom store must round-trip; `OidcTokenResult.tokenType` widens to `"Bearer" | "DPoP"`.
