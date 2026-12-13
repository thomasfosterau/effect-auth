# @thomasfosterau/effect-auth-orm

## 0.14.0

### Minor Changes

- 1a20db5: New package: effect-auth's storage layers on effect-orm, for PostgreSQL and SQLite. It holds the sign-in stores (sessions, users, identifiers, and the single-table identifier store), `EmailPasswordStore`, `UserServiceStore`, `ApiKeyStore`, `RateLimitStore`, the email-verification and password-reset token stores, and `DeviceAuthorizationStore`. They run over this package's `effect_auth_*` tables (the same tables as effect-auth-drizzle), or over an application's own tables mapped with `Columns.defineSchema`.

### Patch Changes

- @thomasfosterau/effect-auth@0.14.0
