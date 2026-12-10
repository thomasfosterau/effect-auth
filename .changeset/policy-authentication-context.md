---
"@thomasfosterau/effect-auth": minor
---

Policies can ask how and when the caller proved who they are. `Authorizer.authorize` / `check` (and `Protected.protectedField`) now merge the session's last proof into the decision context as `authenticationMethods` (a string array), `authenticatedAt` (epoch milliseconds) and `authenticationAge` (milliseconds since the proof, read from the `Clock`), so a stored policy can say "a passkey within the last 15 minutes". They come from the new `Authorizer.CurrentAuthentication` reference, which the session middlewares and `SessionContext.authenticatedLayer` provide from the session (`Types.holderAuthentication`); a machine credential, an impersonation and a caller with no session carry none, so a permit that reads them grants nothing. `Authorizer.provideAuthentication` provides one by hand.

Breaking: those three context keys are the authorizer's alone. A call site's `context.authenticationMethods`, `authenticatedAt` or `authenticationAge` is now dropped.

`Types.sessionAuthentication` / `holderAuthentication` are new; `Reauthentication.Authentication` is now an alias of `Types.SessionAuthentication`.
