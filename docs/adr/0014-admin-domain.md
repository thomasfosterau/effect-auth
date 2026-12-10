# Admin domain

> **Revised in code.** Admin lives in `src/Admin.ts`, not `src/admin/`. A user is an admin when
> `attributes.role` is in `AdminConfig.adminRoles` or their id is in `AdminConfig.adminUserIds`
> (there is no `AdminAccessControl` or `"system-admin"` role), and a ban is stored as
> `attributes.banned` / `banReason` / `banExpires` on the user, not as a `Ban` entity. See
> [docs/CONTEXT.md](../CONTEXT.md). Impersonation is marked in `Session.attributes`
> (`impersonatedBy`, `impersonationExpiresAt`), not a `Session` field; the guard is
> `Impersonation.assertNotImpersonating` (failing with `ImpersonationForbiddenError`), applied to
> password, email, multi-factor, passkey, API-key, linked-account, login-handle and account-deletion
> changes, and the end is `AdminService.stopImpersonating`. An admin target is refused unless
> `AdminConfig.allowImpersonatingAdmins` is set, impersonations do not nest, and starting and
> stopping fire the `afterImpersonationStart` / `afterImpersonationStop` hooks, which `AuditPlugin`
> logs. An impersonation session also records the actor's own session (`impersonatorSessionId`)
> and ends with it: when the administrator signs out, is banned or removed (both revoke their
> sessions) or is demoted through `AdminService.setRole` (which revokes the sessions of a user it
> takes admin standing from), `SessionService.validateSession` refuses the impersonation too. The
> impersonation marks are issuance attributes, which `setSessionAttributes` never changes, and an
> impersonation may not mint what would outlive it: a JWT (`JwtService.sign`), an OIDC
> authorization code or consent (`OidcProviderService.authorize` / `consent`), or a device grant
> (`DeviceAuthorizationService.approve`). The text below is left as written.

The Admin module lives under `packages/effect-auth/src/admin/` in the `effect-auth` core package,
following the same bounded-context-in-core pattern as Organization (ADR-0008). Three decisions
shape it.

**Scope: every pure auth-logic admin operation, no audit logging.** Ships: `listUsers`,
`getUserDetail`, `banUser`/`unbanUser` (creates/deletes a `Ban { userId, reason, expiresAt? }`
feature-local entity per ADR-0015 — not a column on User), `deleteUserAsAdmin` (bypasses
`preventLastCredentialUnlink`), `revokeUserSessions`, `revokeSession`, `forceUpdateUser`,
`impersonate`. Audit logging is deliberately excluded — ADR-0003 places better-auth's commercial
audit/dashboard infrastructure out of scope. Deployers can log admin actions by composing their
own observers around the admin Effects.

**Permission model: reserved `"system-admin"` role checked through the existing
`AuthorizationPolicy`/`RoleStore`.** Mirrors the org pattern from ADR-0009 — a library-reserved
name anchors the check (`AdminAccessControl.requireSystemAdmin(actingUserId)`), but the role-to-
user resolution flows through the existing `RoleStore`. Deployers wire system-admin membership
however they want (env-configured singleton, a `SystemRole` table, an external SSO group claim).
Layered checks (org-scoped admins, IP-allowlist) compose with the policy.

**Impersonation as a Session field, with explicit destructive-op guards.** `Session` grows an
optional `impersonatedBy?: string` (the admin's `userId`), set when the Session was created via
`impersonate(adminUserId, targetUserId)` and never afterwards. The library does not hide the
state — downstream code can inspect it from any Session, and we ship `assertNotImpersonating
(session)` (returning `OperationForbiddenDuringImpersonationError`) as a default-deny guard used
internally on `changePassword`, `deleteUser` (self-delete), `unlinkAccount`, `add2FA`, and
`removeBackupCode`. Deployers wrap their own destructive ops with the same helper.
`endImpersonation(sessionId)` invalidates the session so the admin re-authenticates as
themselves; we don't try to mutate a Session out of impersonation in place.

The Session-field choice here contradicts the active-org placement in ADR-0009, where we chose a
separate `ActiveOrgSelection` entity rather than a Session column. The difference is the security
profile: active-org is a deployment-optional UX concern, but impersonation, if shipped at all, is
a security-critical state that **must** be visible at every authorisation checkpoint. A separate
`ImpersonationMarker` entity would mean every auth check joins a second table to learn whether
impersonation is in effect — exactly the wrong pattern for a signal this load-bearing. We accept
the always-null column on non-impersonated Sessions as the cost of guaranteed inspection.

The broader trade-off in this ADR: shipping impersonation at all. We considered punting it (the
"power tool with abuse potential" argument) and rejected that on the grounds that consumers will
build it themselves — almost certainly worse, almost certainly without the marker, and almost
certainly without the destructive-op guards.

**Amendment (December 2026): a second factor for administrators.** The OWASP Multifactor
Authentication cheat sheet asks for MFA on privileged accounts. `AdminConfig.requireSecondFactor`
(off by default) makes every `AdminService` method, through `requireAdmin`, and every
platform-admin HTTP gate refuse an administrator who holds no verified second factor, with
`AdminError` `code: "SECOND_FACTOR_REQUIRED"` so the app can prompt enrolment rather than show a
bare `403`. A factor is a verified TOTP enrolment by default, or whatever
`AdminConfig.hasSecondFactor` reports. The check is enrolment, not this session's use of it: the
`SecondFactorGate` already challenges an enrolled admin at sign-in. `isAdmin` stays the role-and-id
rule, so an unenrolled administrator is still protected from impersonation and still loses their
impersonations when demoted. Impersonation and SCIM are otherwise unchanged.
