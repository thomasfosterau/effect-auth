---
"@thomasfosterau/effect-auth": minor
---

Lock down device-grant (machine) sessions. The HTTP tier now refuses a machine-class session with `403` on every route except reading the current session, signing out, and `POST /api-keys` when the grant carries `API_KEY_CREATE_SCOPE`; before, it was refused only on the two API-key routes, so a device session could approve another device request (widening its own scopes), reach the admin surface, mint JWTs and drive the OIDC provider. Endpoints that can now answer `403` declare it in the contract.

`DeviceAuthorizationService.approve(userCode, approver)` now takes the approving session instead of a user id (breaking), and refuses an impersonation (`ImpersonationForbiddenError`) and a machine-class session (the new `InteractiveSessionRequiredError`, code `INTERACTIVE_SESSION_REQUIRED`), so an impersonator cannot mint a session that outlives the impersonation. `changePassword` (for an account without a password) and `requestEmailChange` no longer accept a machine session as the recent sign-in that proves the caller.
