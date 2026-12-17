---
"@thomasfosterau/effect-auth": minor
---

OIDC provider: plain OAuth requests without `openid`, for resource servers such as MCP. `resources` entries may be `{ uri, scopes }`, and a resource's scopes are granted only in a request naming that resource. `/authorize` and dynamic registration accept any non-empty set of supported scopes; an ID token is issued only with `openid`, userinfo refuses a token without it, and a plain OAuth grant gets a refresh token without `offline_access` when the client may use the `refresh_token` grant. `scopes_supported` lists the resources' scopes too.
