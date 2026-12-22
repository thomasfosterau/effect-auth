---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider answers the implicit and hybrid response types and `response_mode=form_post`, each off by default. `OidcProviderConfig.legacyResponseTypes` turns on `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token` for the clients whose `responseTypes` name them, with `nonce` required and `at_hash` and `c_hash` in the ID token. `formPostResponseMode` accepts `form_post` for any response type; after a consent page, the answer's new `formPost` holds what that page must post. Prefer `code` with PKCE: OAuth 2.1 drops the implicit and hybrid types.

A `response_mode` the provider does not support is now refused with `invalid_request`; it was ignored. A custom `OidcCodeStore` must keep a pending consent's new `responseType` and `responseMode`, and a custom `OidcPushedRequestStore` the request's `responseMode`.

`JwtService.signIdToken` takes an optional second argument, a function that adds claims once the signing algorithm is known.
