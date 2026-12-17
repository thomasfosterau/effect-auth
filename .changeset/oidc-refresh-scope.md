---
"@thomasfosterau/effect-auth": patch
---

OIDC provider: a refresh request whose `scope` is wider than the grant is refused with `invalid_scope` before the refresh token is rotated, so the client can retry with the same token instead of having its whole grant revoked as token reuse.
