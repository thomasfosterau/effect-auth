---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider's token endpoint serves `client_credentials` and token exchange (RFC 8693), for a service acting for itself or for a user whose token it holds. The [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/mcp-provider.md#tokens-for-services) has the setup.

- A client gets either grant only when it is confidential and registered for it: `grantTypes` and `scope` are new on `trustedClients`, `registerClient` / `updateClient` and `/oauth-clients`. A client without `authorization_code` needs no redirect URI. Dynamic registration still offers neither grant.
- `client_credentials` issues a token with no user, its `sub` the client's id.
- Token exchange trades an access token of this provider for one with one other audience and the same or fewer scopes, where `OidcProviderConfig.tokenExchangePolicy` allows it (without a policy, never). An `actor_token` names who acts for the subject, in the introspection answer's `act`. The new token expires no later than the one it came from, and is refused once that one is revoked.
- `Http.ResourceServer`'s middleware also provides `CurrentPrincipal` (`User::"…"`, or `OidcClient::"…"` for a client's own token) and `CurrentCredential` (`"machine"`), so an `Authorizer` behind it decides for the token's holder. `OidcProvider.accessTokenPrincipal` answers the same principal.
- **Breaking:** `userId` on `OidcAccessTokenInfo` (so on `CurrentAccessGrant`) and on `OidcIntrospection` is an `Option`, `None` for a client's own token, and both gain `act`, an `Option` too. An `AccessTokenVerifier` of your own must return both. `OidcToken.userId` is optional.
- **Breaking, if you verify by introspection:** update resource servers before you register a client for `client_credentials`. An older `layerIntrospection` reads such a token's `sub` as a user id.
- **If you implement `OidcTokenStore`:** allow a token without a `userId`, and persist the new optional fields `exchangedFrom` and `actor`. Without `exchangedFrom`, an exchanged token outlives the revocation of the one it came from. **If you implement `OidcClientStore`:** trusted and admin-created clients now use `grantTypes` and `scope`. `Testing`'s conformance suites check all of it.
