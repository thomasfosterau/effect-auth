---
"@thomasfosterau/effect-auth": minor
---

Fixes from a security audit:

- **OIDC provider:** an authorization code presented twice at the same moment now revokes every token issued for it. Each presentation recorded a token family of its own, so the refused one could hide the family of the one that succeeded, whose tokens then stayed valid. `OidcTokenStore.create` must replace a record with the same `tokenHash`: a store that only inserts should upsert (`oidcTokenStoreConformance` checks it).
- **OIDC provider:** the consent page is sent the `resource` a request names. Show it: it is the server the token will work at.
- **OIDC provider:** redirects to the provider's own endpoints keep the prefix the handler is mounted under, and a request path that starts with `//` no longer yields a redirect to another host.
- **SAML:** a response's `InResponseTo` and `Destination` are read from its root tag, never from an XML comment before it, which could make a response answer a request it was not issued for.
- **SSO:** `SsoService.handleCallback` and `POST /sso/callback` take `providerId` and `iss`, and refuse a callback whose state was issued for another connection or whose issuer is not the connection's. Pass them, with a redirect URI per connection, to stop an identity provider mix-up.
- **HTTP API and Shared Signals:** JSON nested more than 100 levels deep is refused with a `400` (or `invalid_request` for a security event token) instead of failing the server with a `500`.
- **Resource server:** the URL a DPoP proof is checked against takes its host from the configured resource, even for a request path that starts with `//`.
