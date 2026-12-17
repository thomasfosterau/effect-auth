---
"@thomasfosterau/effect-auth": minor
---

Add `ResourceServer` to `./http`: Protected Resource Metadata routes (RFC 9728), a bearer middleware that checks a token for one resource and provides `CurrentAccessGrant`, the `401` / `403` challenges with `resource_metadata` and `insufficient_scope`, scope implications, and an `AccessTokenVerifier` seam with a layer over the in-process OIDC provider.
