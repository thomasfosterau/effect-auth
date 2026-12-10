---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider can restrict access tokens to one protected resource (RFC 8707). `OidcProviderConfig.resources` lists the resources (an MCP server's URL, say); a `resource` on the authorization or token request then restricts the tokens to it, a refresh keeps it, and an unlisted one is `invalid_target`. The new `verifyAccessToken(token, { resource, method, url, presentation })` checks a token at its resource, DPoP-bound tokens included, and userinfo refuses a token restricted to another resource. Without `resources`, `resource` is ignored as before. `OidcToken` gains `audience` and `OidcAuthorizationCode` `resource`, which a custom store must round-trip; the layer dies with `OidcProviderConfigError` when a listed resource is not an absolute URI.
