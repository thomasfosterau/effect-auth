# @thomasfosterau/effect-auth-orm

## 0.19.0

### Minor Changes

- 4318633: Upgrade `effect-orm`, `effect-orm-pg` and `effect-orm-sqlite` to `^0.6.0`. Read nullable columns as `Option`, write SQL `NULL` as `Option.none()`, and omit undefined optional options-object keys.

### Patch Changes

- @thomasfosterau/effect-auth@0.19.0

## 0.18.0

### Patch Changes

- Updated dependencies [1cc7208]
  - @thomasfosterau/effect-auth@0.18.0

## 0.17.3

### Patch Changes

- Updated dependencies [48a8151]
  - @thomasfosterau/effect-auth@0.17.3

## 0.17.2

### Patch Changes

- Updated dependencies [207e557]
- Updated dependencies [c8d1102]
  - @thomasfosterau/effect-auth@0.17.2

## 0.17.1

### Patch Changes

- abc07a4: First OIDC trusted-publishing release of `@thomasfosterau/effect-auth-orm`. The package is public since 0.14.0 (hand-published once so its npm trusted publisher could be bound); this patch release goes through `release.yml` under OIDC, with no `NPM_TOKEN`.
- @thomasfosterau/effect-auth@0.17.1

## 0.14.0

### Minor Changes

- 1a20db5: New package: effect-auth's storage layers on effect-orm, for PostgreSQL and SQLite. It holds the sign-in stores (sessions, users, identifiers, and the single-table identifier store), `EmailPasswordStore`, `UserServiceStore`, `ApiKeyStore`, `RateLimitStore`, the email-verification and password-reset token stores, and `DeviceAuthorizationStore`. They run over this package's `effect_auth_*` tables (the same tables as effect-auth-drizzle), or over an application's own tables mapped with `Columns.defineSchema`.

### Patch Changes

- @thomasfosterau/effect-auth@0.14.0
