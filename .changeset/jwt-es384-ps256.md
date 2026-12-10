---
"@thomasfosterau/effect-auth": minor
---

`JwtService` signs with `ES384` and `PS256` as well as `ES256` and `EdDSA` (`JwtConfig.algorithm`, `JWT_ALGORITHM`). The new `JWT_ALGORITHMS` lists them, and `JwtService.verify` accepts a token from any stored key in any of them, so switching algorithms and rotating keeps earlier tokens valid. `RemoteJwksVerifier` accepts `PS256` and `ES384` by default, and an OAuth or OIDC `id_token` may now be signed with either. ES256 stays the default.
