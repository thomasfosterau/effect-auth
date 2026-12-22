---
"@thomasfosterau/effect-auth": minor
---

The OIDC provider supports Front-Channel Logout and Session Management, both off by default.

- `logout.frontchannel` loads each client's `frontchannelLogoutUri` in the user's browser as the session ends. `POST /oauth2/end-session/confirm` does the same for your own sign-out button.
- `sessionManagement` adds `session_state` to authorization responses and serves the `check_session_iframe` at `/oauth2/check-session`.
- Both rely on third-party cookies, which Safari and Firefox block. Prefer Back-Channel Logout where the client supports it.

**Breaking** for a custom `OidcSessionClientStore`: it needs `listBySessionId`, which reads a session's records without taking them. `Testing.oidcSessionClientStoreConformance` checks it. A custom `OidcProviderService` needs `sessionManagementEnabled` and `frontchannelLogouts`.
