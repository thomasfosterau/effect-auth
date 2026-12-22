---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider takes pushed authorization requests (RFC 9126): `OidcProviderConfig.par` turns on `POST /oauth2/par`, whose `request_uri` stands for the request at `/oauth2/authorize`, and `par.required` refuses any other. It needs the new `OidcPushedRequestStore` (`memoryOidcPushedRequestStore`, and `Testing.oidcPushedRequestStoreConformance` for your own). An authorization code can be bound to a DPoP key (RFC 9449 §10), by the `dpop_jkt` parameter or a proof on the pushed request; a custom `OidcCodeStore` must keep the code's new `dpopJkt` and `requestUriHash`.

`profile: "fapi2"` holds the provider to the authorization-server rules of the FAPI 2.0 Security Profile: pushed requests, `private_key_jwt` with the issuer as `aud`, DPoP-bound tokens, ES256 and EdDSA only, 60-second codes and refresh tokens that are not rotated. A configuration that contradicts it dies at build.

A client assertion whose `iat` is more than 30 seconds in the future is now refused.

Breaking: `OidcProviderService.authorizeAnonymous` can now also fail with `OidcProviderError`, for an unusable `request_uri`.
