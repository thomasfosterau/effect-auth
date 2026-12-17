---
"@thomasfosterau/effect-auth": patch
---

HTTP tier: new opt-in `publicDocumentCacheControl` option on `Http.make` sets `Cache-Control` on the public documents (`/jwks`, the OIDC provider's `/.well-known/jwks.json`, and the discovery documents). Off by default, since key rotation makes a new key active at once and a downstream-cached JWKS could outlive a relying party's refetch window.
