# @thomasfosterau/effect-auth-orm

## 0.23.0

### Minor Changes

- 54d715f: Setting up an app takes one layer and, on SvelteKit, one call.
  
  - **`Auth.Services.layer`** (also `@thomasfosterau/effect-auth/Services`) holds every service `Http.make` requires: sessions, users, email and password, verification, password reset, the rate limiter and the root secret. Give it your stores and an `EmailSender`. Verification and password-reset emails carry the link to your page as `params.url`.
  - **`SvelteKit.make`** (`@thomasfosterau/effect-auth-sveltekit`) runs auth inside a SvelteKit app and answers the `handle` hook, which also serves the auth API, and the `signIn`, `signUp` and `signOut` form actions.
  - **`Preset.layerMigrated(Migrator)`** (`@thomasfosterau/effect-auth-orm`) migrates the database and provides every store over it.
  - **`@thomasfosterau/effect-auth-sveltekit` now has a required peer, `@thomasfosterau/effect-jsonapi`**, which the auth handler needs. Install it beside the package.
  - **`emailCallbacks` wires straight into the services.** `sendVerificationEmail`, `sendResetPassword` and `sendMagicLink` fail with the error their configs expect (`EmailVerificationError`, `PasswordResetError`, `MagicLinkError`), with the `AuthError` they used to fail with as its `cause`.
  - `memoryStores` in `@thomasfosterau/effect-auth/testing` includes `PasswordResetUserStore`, so a password reset works over it.

### Patch Changes

- b06f362: Update to effect-connect 0.18, `@thomasfosterau/argon2` 0.3 and effect-domain 0.2.1.
  
  - **`EmailSender.layerConnect` and `SmsSender.layerConnect` check each message before they send it.** One effect-connect refuses (a quoted local part, a line break in a rendered subject, a number not in E.164 form, an empty SMS) now fails with an `AuthError` whose `cause` is the `EmailValidationError` or `SmsValidationError`, before any request. `from` is checked the same way, and is still given as plain strings.
  - **Breaking, through effect-connect:** use its providers (`effect-connect-resend`, `effect-connect-twilio`) at a matching version. A provider's `EmailSendError` or `SmsSendError`, the `cause` of a failed send, says why in `reason`; its own `status`, `rateLimited` and `retryAfter` are gone. Read them with effect-connect's `Errors.statusOf` and `Errors.isRateLimited`.
  - **`effect-auth-argon2` gives memory back.** An expensive hash's memory returns to the runtime after the call, and nothing derived from a password stays in it.
- Updated dependencies [54d715f]
- Updated dependencies [b06f362]
- Updated dependencies [5ad9dd3]
  - @thomasfosterau/effect-auth@0.23.0

## 0.22.0

### Patch Changes

- Updated dependencies [12516b4]
- Updated dependencies [8ef5056]
  - @thomasfosterau/effect-auth@0.22.0

## 0.21.3

### Patch Changes

- Updated dependencies [9f4470f]
  - @thomasfosterau/effect-auth@0.21.3

## 0.21.2

### Patch Changes

- 933ea63: Accept `@thomasfosterau/effect-orm`, `-orm-pg` and `-orm-sqlite` 0.8 and 0.9 as peers. effect-auth-orm's `AnyDatabase` now type checks against effect-orm 0.8, which narrowed what a database may hold.
- e357cc2: Spell out the one-letter parameter names in the declarations and doc comments, so an editor shows what each argument is. Behaviour is unchanged.
- Updated dependencies [8ae1a50]
- Updated dependencies [e357cc2]
  - @thomasfosterau/effect-auth@0.21.2

## 0.21.1

### Patch Changes

- @thomasfosterau/effect-auth@0.21.1

## 0.21.0

### Minor Changes

- cf74a5d: Consent, Shared Signals and SCIM each close a gap the security audit found.
  
  **OIDC consent is recorded per resource.** With several `resources` (RFC 8707), a user who approved a scope at one was not asked when the same client wanted it at another. `OidcConsent` gains `resources`, the consent page gets the `resource` it is asking about, and a request naming a resource the user has not approved asks again.
  
  Migration: keep the new field in your `OidcConsentStore` (a nullable JSON column will do) and run `Testing.oidcConsentStoreConformance`. A record without it covers only requests that name no resource, so those users are asked once more.
  
  **Shared Signals events that arrive out of order no longer lift a newer ban.** Under `onAccountDisabled: "ban"`, the ban records when its event happened (`attributes.banEventAt`), and an older `account-enabled` is ignored.
  
  **The Shared Signals stream limit is atomic.** Breaking for a custom `SsfStreamStore`: `create(stream, maxPerReceiver)` now takes the limit, checks it and inserts in one atomic step, and answers an `Option`, `None` at the limit. `effect-auth-orm`'s store does.
  
  **SCIM keeps an organization's last owner.** Deactivating the last active owner is a `409` when the organization does not manage them. A managed one is still deactivated, since the directory decides who left, and a warning is logged.
- c932b63: `OrganizationService` and `OrganizationStore` are split by concern, so an app implements and mocks only what it uses. Everything stays in `Auth.Organization` (`./Organization`).
  
  **Breaking:**
  
  - `OrganizationService.layer(config)` is now `Auth.Organization.layer(config)`, with the same config. It provides six services; call each method on the one that has it now:
    - `OrganizationService`: create, update, delete, read and list organizations, `setDefaultRole`
    - `MembershipService`: members, their roles, `checkPermission`, `requirePermission`, `requireMembership`
    - `InvitationService`: invitations
    - `TeamService`: teams and team members
    - `OrgRoleService`: custom roles
    - `OrganizationDomainService`: domain claims and `provisionJitMembership`
  - `OrganizationStore` keeps the organizations; `MemberStore`, `InvitationStore`, `TeamStore` and `OrgRoleStore` have the rest, with the same methods. Offer an implementation of all of them with `Layer.succeedContext(Auth.Organization.organizationStores(stores))`. An app without teams, custom roles or invitations provides that store's `disabled` layer instead.
  - `Auth.Organization.make` is gone; build the layers. `organizationEntityResolver` takes `{ organizations, members, teams }`.
  - The span of each method carries its new service's name.
  
  `requirePermission` and `requireMembership` now answer the membership they checked. `MembershipService` also offers the rules the other services apply: `requireGrant`, `requireHolds`, `rolePermissions`, `staticRolePermissions`, `ensureCapacity` and `createMembership`.
  
  The effect-orm, drizzle and core `/sql` layers keep their names and provide all five stores. Over HTTP, an operation answers `404` when the service it needs is not provided.
- cf6f5e7: Closes races in which a write made from an earlier read undid a security change, and bounds the work a forwarded certificate chain can cause.
  
  - **Breaking for `ApiKeyStore` implementers:** `update` is now `update(id, changes)`, writes only the fields `changes` names, and answers `None` for an unknown key. It used to replace the whole record, so renaming a key while it was being used restored the use, and renaming it while it was being disabled re-enabled it. `applyApiKeyChanges` is the new contract as a pure function, and `apiKeyStoreConformance` checks it. The `EditApiKey` command of the API key aggregate carries `changes` instead of `key`.
  - A dynamically registered OIDC client that updates itself no longer undoes an operator's disable or delete that lands while its `sector_identifier_uri` or the registration policy is being checked.
  - The in-memory stores for SCIM connections, organization domains, passkeys, one-time-code second factors and OIDC clients no longer create a record that is gone on `update`. A SCIM request in flight brought back a connection revoked meanwhile, with its token.
  - `PendingMultiFactorStoreKV`: a failed attempt being counted no longer brings back a challenge that was redeemed or deleted meanwhile.
  - On SQLite, a read scope's "every element is within" test refuses a list holding a JSON `null`, as the kernel and PostgreSQL do. It used to let the row through. `ReadScope.Row` arrays may now hold `null`.
  - A certificate path search verifies at most 100 signatures. CA certificates that all issue one another made it try every ordering of them, in a forwarded client certificate chain or a passkey attestation.
  - The DER reader no longer overflows the stack on an element with thousands of children, nor takes quadratic time over a long object identifier or a long list of names.
- 0ab861f: **Breaking for custom stores:** three service writes no longer write back a whole record they read earlier, so a change that lands in between is kept. Each store below gains a required method; the conformance suites in `/testing` check them.
  
  - `SessionStore.setAttributes(sessionId, { set, unlessPresent? })` merges attributes into the stored session. Overlapping `setSessionAttributes` calls both land, and a session can no longer lose its device key to one, or be bound twice. `setSessionAttributes` now fails with `SessionNotFoundError` for a session revoked meanwhile.
  - `CredentialStore.rename(credentialId, name)` writes only a passkey's name, so a rename no longer rolls back the signature counter of a sign-in that landed meanwhile.
  - `OrganizationDomainStore.recordVerification(checked, result)` records a DNS check only while the claim is as it was checked. `verifyDomain` no longer overwrites an operator's attestation, and answers the claim as it now stands.

### Patch Changes

- Updated dependencies [cf74a5d]
- Updated dependencies [f6bfa79]
- Updated dependencies [874dec5]
- Updated dependencies [c4627a2]
- Updated dependencies [a78f3bf]
- Updated dependencies [d2b954f]
- Updated dependencies [c932b63]
- Updated dependencies [d0d37e8]
- Updated dependencies [cf6f5e7]
- Updated dependencies [0ab861f]
- Updated dependencies [cf7749d]
  - @thomasfosterau/effect-auth@0.21.0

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
