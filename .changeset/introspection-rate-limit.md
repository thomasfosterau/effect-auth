---
"@thomasfosterau/effect-auth": minor
---

Token introspection works over a service binding under the default IP rate limits. `POST /oauth2/introspect` answered `429` to any request with no client address, and limited an authenticated resource server to 600 calls a minute. The default rule now counts only calls refused with `401`, 60 a minute per address, so a caller with the right credentials is never limited.

`EndpointRateLimitRule` gains `counts: "refusals"` for this. Use it only where callers hold a high-entropy secret. If you dropped the introspection rule from `defaultEndpointRules` to get past the `429`, you can put it back.
