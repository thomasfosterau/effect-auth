# @thomasfosterau/effect-auth-orm

## 0.20.0

### Minor Changes

- 13ba6ac: effect-auth-orm's `Preset` writes users, API keys and organizations through the core's `Auth.Domain` aggregates (new `Aggregates` module). Their `auth_*` tables gain a `version` column, which `Preset.migrate` adds; a database you move with migration files takes it from `FromSql.statements`, or from `FromSql.versionStatements` alone if it already moved. Pass `outbox` (`Aggregates.sqlOutboxLayer()`, say) to `Preset.layer` to record each write's domain events in its transaction. A write to a user, key or organization record that does not exist now fails with `AuthError` where it used to do nothing. The `effect_auth_*` tables and the stores over them are unchanged.
  
  `Domain.Records.find` takes a list for any field, and `Records.erase` deletes by the same lookup in one statement.
- 186c9d2: Add `Preset`, the fixed `auth_*` tables as one effect-orm database with every store over them: `layer`, `clientLayer`, `migrate` (moves a database the core's `Sql.migrate` created first, then runs a dialect's effect-orm migrator), `purgeExpired`, `drop` and `tableNames`. Add `AdminUserStore`, so the preset covers every store the core's `Sql.layer` does, and export `EmailPasswordStore.writePassword`.
- deb55fc: Add `SharedSignalsStores`, the Shared Signals stream and replay stores, over new `auth_ssf_*` tables. `Preset.migrate` creates the tables and `Preset.purgeExpired` sweeps old replay records; the store layers stay outside `Preset.layer`.
- 13918e1: WebAuthn Level 3 features for passkeys:
  
  - `WebAuthnConfig.relatedOrigins` lets other sites use the relying party's passkeys, and `Http.make` lists them at `GET /.well-known/webauthn`.
  - `WebAuthnConfig.hints` reaches the creation and request options.
  - `WebAuthnConfig.prf` asks for the PRF extension and records whether a passkey supports it (`prfEnabled`).
  - The browser client adds `passkeys.upgrade()` (a passkey with no prompt after a password sign-in), `passkeys.syncWithAuthenticator()` and `passkeys.capabilities()`, keeps password managers in step through the Signal API, and uses the browser's own JSON helpers when it has them.
  - effect-auth-svelte adds `PasskeyUpgrade`.
  
  A passkey sign-in naming a credential the server does not hold still answers `401` "Passkey sign-in failed", now with the code `PASSKEY_UNKNOWN`. `WebAuthnService` has a new required member, `relyingParty`, so an implementation of your own must add it. The SQL schemas gain `auth_webauthn_credential_prf` (`./sql`) and a nullable `prf_enabled` column (effect-auth-orm): run `migrate`.

### Patch Changes

- 1fb2e2c: The effect-orm peers also accept 0.7.
- Updated dependencies [5d91095]
- Updated dependencies [5ff9321]
- Updated dependencies [03c72e0]
- Updated dependencies [016adeb]
- Updated dependencies [5d7c829]
- Updated dependencies [c03b5bb]
- Updated dependencies [b1a6dfe]
- Updated dependencies [de0dbdc]
- Updated dependencies [4d09aac]
- Updated dependencies [b1ac458]
- Updated dependencies [6229697]
- Updated dependencies [016adeb]
- Updated dependencies [ed4c9df]
- Updated dependencies [b2c691d]
- Updated dependencies [3a7fb45]
- Updated dependencies [13ba6ac]
- Updated dependencies [72d1a33]
- Updated dependencies [deb55fc]
- Updated dependencies [3e114a8]
- Updated dependencies [b15c341]
- Updated dependencies [13918e1]
  - @thomasfosterau/effect-auth@0.20.0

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
