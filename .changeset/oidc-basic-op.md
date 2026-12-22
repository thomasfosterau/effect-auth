---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider covers what the OpenID Basic and Config OP certification plans ask for, and CI runs both plans.

- `POST /oauth2/authorize` takes the authorization request as a form, and answers a `303` to the same request as a `GET`. `POST /oauth2/userinfo` takes the access token in the `Authorization` header or as the form parameter `access_token`.
- An authorization request with `request` or `request_uri` is refused with `request_not_supported` or `request_uri_not_supported`, where they were ignored. Discovery says neither is supported.
- `JwtConfig.algorithm` accepts `RS256` (`JWT_ALGORITHM=RS256`), which OpenID certification requires of ID tokens. The default stays `ES256`. Call `rotateKey` after changing the algorithm.
- Discovery's `id_token_signing_alg_values_supported` names the algorithm the provider signs with, where it always said `ES256` and `EdDSA`.
- `./client/testing`'s `makeServerFixture` mounts the OIDC provider with `oidcProvider`.
- **Breaking, if you implement `JwtService` yourself:** add `signingAlgorithms`. **Breaking, if you match on `JwtAlgorithm` exhaustively:** handle `RS256`.
