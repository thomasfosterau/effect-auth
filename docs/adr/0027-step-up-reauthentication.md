# Step-up re-authentication

Credential and identity changes used to ask "was this session created in the last five minutes?"
(`POST /api-keys`, `DELETE /identifiers/:id`, `requestEmailChange` without a password). A user
signed in an hour ago had to sign out and in again, and nothing recorded how a session was earned.

## Decision

1. **A session records its last proof** in two issuance attributes: `authenticatedAt` (epoch
   milliseconds) and `authenticationMethods` (an `amr`-style list: `password`, `magic-link`,
   `email-otp`, `passkey`, `totp`, …). Both are in `SESSION_ISSUANCE_ATTRIBUTES`, so
   `setSessionAttributes` never forges them. A sign-in records its method and leaves the time to
   `createdAt`; a session from before the attributes existed reads as proved at creation. No
   schema change: they live in the attribute bag every store already holds.
2. **`ReauthenticationService.reauthenticate(session, proof)`** checks a password, a TOTP code, an
   emailed sign-in code or a passkey assertion for the session's user, fires `beforeAuthenticate`
   first (a re-authentication is a guess like any sign-in), and stamps the session. It refuses an
   impersonation and a machine session. Over HTTP it is `POST /reauthentications` (`204`), with
   password, TOTP and email-code proofs; passkeys stay service-level until the HTTP passkey
   ceremony lands.
3. **`Reauthentication.isRecent` / `requireRecent` / `guardRecentSession`** decide freshness:
   within `ReauthenticationMaxAge` (default five minutes) of the last proof, optionally with a
   second factor or one of named methods. A machine session and an impersonation are never
   recent. A refusal is `ReauthenticationRequiredError` (`REAUTHENTICATION_REQUIRED`, `403`).
4. **The gates**: the services that enrol or remove a credential (`WebAuthnService` registration
   and `deleteCredential`, `ApiKeyService.create`, `OAuthService.linkAccount` / `unlinkAccount`)
   call `guardRecentSession` after the impersonation guard; with no session in context (a
   server-side call) it passes, and machine sessions are left to the HTTP tier's scopes. The HTTP
   tier also gates signing out other sessions. Calls that already take the current password
   (`changePassword`, the multi-factor changes) keep it as their proof.
5. **The policy kernel reads the same proof**: `Authorizer` merges `Authorizer.CurrentAuthentication`
   (provided from the session by the session middlewares and `SessionContext.authenticatedLayer`)
   into the decision context as `authenticationMethods`, `authenticatedAt` and
   `authenticationAge`, so a declarative policy can require a method or a recent proof. As in
   `isRecent`, a machine session and an impersonation carry none, and a call site cannot supply
   them.

## Consequences

- A stale session gets `403 REAUTHENTICATION_REQUIRED`; the client re-authenticates
  (`client.reauthenticate`, `ReauthenticateForm`) and retries, without signing out.
- A trusted-device cookie still never satisfies step-up: it skips a sign-in's challenge only.
- A new credential- or identity-changing method joins the gated list.
