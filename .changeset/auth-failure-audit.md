---
"@thomasfosterau/effect-auth": minor
---

Failed sign-ins, lockouts and authorization denials are now audited. A new `afterAuthenticationFailure` hook fires whenever a flow that fired `beforeAuthenticate` fails (a plugin refused it or the credential did not check out), with the attempt's method, handle and user and a stable `reason` (`invalid-credentials`, `second-factor-failed`, `locked`, `rate-limited`, `captcha-failed`, `banned`, `unverified`); it never carries the credential or captcha token, and an `AuthError` fires nothing. `Authorizer.layer` takes an `onDecision` tap, and `auditAuthorizationDecision` logs each denial as `authz_fail`.

`AuditPlugin` now logs under the OWASP Logging Vocabulary names (`user_created`, `authn_login_success`, `authn_login_fail`, `authn_login_lock`, `excess_rate_limit_exceeded`, `authn_password_change`, `session_logout`, `authz_admin`) with the vocabulary's `event` field and the client address when a `ClientIP` is in scope. The old message names (`auth.signIn`, ...) move to an `alias` field, kept for one minor: update log filters that match on them. It also logs password resets.
