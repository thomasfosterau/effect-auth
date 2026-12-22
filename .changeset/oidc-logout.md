---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider does RP-Initiated Logout and Back-Channel Logout, and CI runs the OpenID conformance suite's plans for both. `OidcProviderConfig.logout` turns them on; the [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/oidc-logout.md) has the setup.

- `GET` and `POST /oauth2/end-session` end the browser's session for a client that proves it with an ID token, and return the user to a registered `post_logout_redirect_uri`. Any other request goes to the app's logout page.
- With an `OidcLogout.OidcSessionClientStore`, an `HttpClient` (or an `OidcLogoutSender`) and `Plugins.OidcLogoutPlugin`, each client with a `backchannel_logout_uri` is posted a signed Logout Token when a session it holds a grant from ends. ID tokens then carry `sid`.
- Clients register `postLogoutRedirectUris` and `backchannelLogoutUri` as trusted clients, through `/oauth-clients`, by dynamic registration or in a metadata document.
- New hook `afterSessionsEnded`: every sign-out, revocation and eviction, with the stored session ids or the user whose sessions all ended.
- `DeliveryScheduler.runDetached` runs work off the response path. `Testing.oidcSessionClientStoreConformance` checks an `OidcSessionClientStore`.
- An outbound request answered with no body (`204`) reads as an empty body, where it failed.
- **Breaking, if you implement `JwtService` yourself:** add `signLogoutToken`. **If you implement `OidcProviderService` yourself:** add `logoutEnabled`, `endSession` and `sessionsEnded`.
- **If you implement `OidcCodeStore`, `OidcTokenStore` or `OidcClientStore`:** persist the new optional fields, `session` on a code, `sid` on a token, and `postLogoutRedirectUris`, `backchannelLogoutUri` and `backchannelLogoutSessionRequired` on a client. Without the first two, a refreshed ID token loses its `sid`.
