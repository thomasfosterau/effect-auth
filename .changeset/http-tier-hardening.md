---
"@thomasfosterau/effect-auth": minor
---

Harden the HTTP tier.

- **Breaking:** an API key's `permissions`, `remaining` and `rateLimit` are now set only by the server. `POST /api-keys` and `PATCH /api-keys/:id` answer `403` when a request sets one, so an application may treat them as granted authority. To let owners narrow their own keys as before, pass `Http.make({ apiKeyClientAttributes: Http.API_KEY_AUTHORITY_ATTRIBUTES })` (or name the ones you allow), and then never read them as authority. A key's `permissions` in a request is bounded at 8 KiB as JSON.
- `defaultEndpointRules` covers `POST /email-changes/redemptions`, `POST /account-deletions/redemptions`, `GET /oauth2/userinfo`, the RFC 7592 `/register/{clientId}` calls and every `/scim/v2` route.
- Every answer to a request that presented a session, a SCIM token or a registration access token is `Cache-Control: no-store`, so a shared cache never serves one caller's `GET /sessions`, `/api-keys` or `/admin/users` to another.
- `makeAuthorizationMiddleware` answers every refusal with the one `403` `Not authorized` and no `code`; the decision's reason is logged, not returned.
- `./client/testing`'s `makeServerFixture` takes `apiKeyClientAttributes`, passed to `Http.make`.
