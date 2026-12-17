---
"@thomasfosterau/effect-auth": minor
---

Add token introspection (RFC 7662): `OidcProviderConfig.introspection` lists the clients that may call the new `POST /oauth2/introspect` endpoint, `OidcProviderService.introspect` answers from the token store (so a revoked token is inactive at once), and `ResourceServer.AccessTokenVerifier.layerIntrospection` verifies access tokens from another Worker over an `HttpClient`, with the resource's own audience and DPoP checks run by the provider.
