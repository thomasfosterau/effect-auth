---
"@thomasfosterau/effect-auth": minor
---

Keep an impersonation from outliving itself. `POST /tokens`, `GET /oauth2/authorize` (when it would issue a code) and `POST /oauth2/consent` now answer `403` to an impersonation session, and `JwtService.sign`, `OidcProviderService.authorize` and `OidcProviderService.consent` refuse one in context with `ImpersonationForbiddenError` (their error types widen). The HTTP tier now provides the resolved session as `CurrentSession` to the services it calls, so their own `Impersonation.guardCurrentSession` checks see it.

An impersonation session records the administrator's own session (`impersonatorSessionId`) and ends with it: signing out, a ban, removal, or a demotion through `AdminService.setRole` (which now revokes the sessions of a user it takes admin standing from) ends the impersonation too. `impersonatedBy`, `impersonationExpiresAt` and `impersonatorSessionId` join `SESSION_ISSUANCE_ATTRIBUTES`, so `setSessionAttributes` can no longer change or clear them.
