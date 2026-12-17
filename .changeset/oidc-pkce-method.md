---
"@thomasfosterau/effect-auth": patch
---

OIDC provider: an authorization request with a `code_challenge` and no `code_challenge_method` is refused with `invalid_request`. RFC 7636 reads an absent method as `plain`, which the provider does not support; it was stored as S256 and then failed at the token endpoint.
