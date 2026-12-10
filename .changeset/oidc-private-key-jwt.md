---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider now accepts `private_key_jwt` client authentication (RFC 7523) at the token and revocation endpoints. Providing an `OidcClientAssertionStore` (`memoryOidcClientAssertionStore()` for one instance) turns it on: a client registers `jwks` or a `jwks_uri` (fetched through the outbound client when an `HttpClient` is provided) and authenticates with a signed `client_assertion` (RS256, ES256 or EdDSA), whose `jti` is spent once. Trusted clients take `jwks` too. A `private_key_jwt` client is never let in without its assertion. `OIDC_TOKEN_ENDPOINT_AUTH_METHODS` gains `private_key_jwt`, which discovery advertises, with the signing algorithms, only while the store is provided.
