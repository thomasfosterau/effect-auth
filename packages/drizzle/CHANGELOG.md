# @thomasfosterau/effect-auth-drizzle

## 0.23.0

### Patch Changes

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

- e357cc2: Spell out the one-letter parameter names in the declarations and doc comments, so an editor shows what each argument is. Behaviour is unchanged.
- Updated dependencies [8ae1a50]
- Updated dependencies [e357cc2]
  - @thomasfosterau/effect-auth@0.21.2

## 0.21.1

### Patch Changes

- @thomasfosterau/effect-auth@0.21.1

## 0.21.0

### Minor Changes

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

- f6bfa79: The last notes of the security audit are fixed.
  
  - **Device-bound sessions are rate limited by default**: `POST /device-bound-sessions` and `POST /device-bound-sessions/refresh` share 300 requests a minute for each address.
  - **A cached session is held to `deviceBoundSessions.required`**: a snapshot of a session that was never bound stops working when the registration window ends, not at the cache's `maxAge`. Binding a session clears its snapshot from the browser.
  - **`tokenExchangePolicy` can refuse a DPoP-bound token presented without its key**: the context holds `subjectBound` and `subjectKeyProved`.
  - **Remote key sets are capped at 1,000 URLs** for each service, dropping the least recently used, so URLs that tenants and registered clients choose cannot grow memory without end.
  - **Read scopes no longer fail the query** where `readScopeWhere` compares a boolean on SQLite, or where it or drizzle's `readScopeFilter` compares an `INTEGER` column on PostgreSQL with a fraction or a number past 32 bits.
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

### Patch Changes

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

### Patch Changes

- @thomasfosterau/effect-auth@0.19.0

## 0.18.0

### Patch Changes

- Updated dependencies [1cc7208]
  - @thomasfosterau/effect-auth@0.18.0

## 0.17.3

### Patch Changes

- 48a8151: Reject malformed indexed reads, including empty DER object identifiers and unknown Drizzle promoted-column mappings, instead of silently substituting fallback values. Also reject OIDC id_tokens exactly at their `exp` boundary.
- Updated dependencies [48a8151]
  - @thomasfosterau/effect-auth@0.17.3

## 0.17.2

### Patch Changes

- Updated dependencies [207e557]
- Updated dependencies [c8d1102]
  - @thomasfosterau/effect-auth@0.17.2

## 0.17.1

### Patch Changes

- @thomasfosterau/effect-auth@0.17.1

## 0.17.0

### Patch Changes

- Updated dependencies [e26f13d]
- Updated dependencies [75ee30b]
- Updated dependencies [2cc7e33]
- Updated dependencies [70253d2]
- Updated dependencies [e82fe2a]
- Updated dependencies [a6c7a4b]
- Updated dependencies [35ac7a3]
- Updated dependencies [30aae10]
- Updated dependencies [1df2ed0]
- Updated dependencies [769e9e1]
- Updated dependencies [e2555eb]
- Updated dependencies [43de781]
- Updated dependencies [a02d097]
  - @thomasfosterau/effect-auth@0.17.0

## 0.16.0

### Patch Changes

- 3e38a72: Correctness fixes from the 17 December audit:
  
  - **Password reset keeps the policy's refusal.** `PasswordResetService.resetPassword` fails with the `PasswordPolicyError` itself (`PASSWORD_TOO_SHORT` and the rest) instead of a generic `PasswordResetError`, and `POST /password-resets/redemptions` answers `400` with that code in `meta.code`. The reset token is not spent, so the user can try another password. Breaking for callers that `catchTag("PasswordResetError")` to see a policy refusal.
  - **Ids and salts come from the `SecureRandom` in context.** `EmailPasswordService` and `AuthLifecycleService` resolve `SecureRandom` in `make` (`EmailPasswordService.layer` now provides `PlatformCrypto.layer`, as the other service layers do; a direct `EmailPassword.make` caller provides a `SecureRandom`). The `./sql` user stores, the drizzle `EmailPasswordStore`, `argon2idHasherLayer` and effect-auth-argon2's `argon2HasherLayer` use the `SecureRandom` in context where they are built, falling back to Web Crypto, so a seeded or validated generator is no longer bypassed.
  - **Follower and member lookups can fail.** `OwnedAccess.IsFollower.isFollower` and `IsMember.isMember` now have an error channel, `OwnedAccess.RelationLookupError`, and `relationFacts`, `OwnedAccess.canView` and `ReferenceAccess.canView` pass it on instead of reading an outage as "not visible". An unprovided seam still answers `false`. Wrap a seam's layer in `OwnedAccess.isFollowerOrNobody` / `isMemberOrNobody` to keep the old answer, logged. Breaking for implementers who typed the error channel as `never` explicitly, and for callers relying on `canView` never failing. The drizzle `isFollowerLayer` / `isMemberLayer` accept the new error type.
  - **The OpenAPI cookie scheme names the real cookie.** `AuthMiddleware`'s cookie scheme is now keyed `sessionCookie` (was `conduit_session`) and advertises the cookie the default configuration sets, `__Host-conduit_session`. `makeAuthMiddleware(config)` builds a middleware tag and layer whose scheme names the cookie a given `CookieConfig` sets, and `sessionCookieSecurityFor(config)` the scheme alone. Breaking for code that implements `AuthMiddleware`'s handlers itself (`conduit_session` is now `sessionCookie`). The cookie name is unchanged.
  - **SSO, OIDC provider, Google One Tap and JWT errors carry a `code`** (`SSO_ERROR`, `OIDC_PROVIDER_ERROR`, `GOOGLE_ONE_TAP_ERROR`, `JWT_ERROR`), which the HTTP tier now sends with their refusals. A failure of the identity provider during the SSO callback (the code exchange or profile fetch) is the new `SsoUpstreamError` (`SSO_UPSTREAM_FAILED`), answered as a logged, generic `500` instead of a `400` carrying the IdP's answer. Breaking for callers that caught those failures as `SsoError`.
- Updated dependencies [3e38a72]
- Updated dependencies [21f976b]
- Updated dependencies [cd55efa]
- Updated dependencies [e1b7c6c]
- Updated dependencies [e1b7c6c]
  - @thomasfosterau/effect-auth@0.16.0

## 0.15.0

### Patch Changes

- Updated dependencies [171a4a1]
  - @thomasfosterau/effect-auth@0.15.0

## 0.14.0

### Patch Changes

- @thomasfosterau/effect-auth@0.14.0

## 0.13.0

### Minor Changes

- 22912d9: Drizzle stores for account hygiene and the per-user session cap:
  
  - `AccountActivityStore` (`Drizzle.AccountActivityStore.layer(tables)`) keeps each user's last sign-in in the new `effect_auth_account_activity` table on PostgreSQL, SQLite and MySQL, so `AccountHygieneService` runs on drizzle. Run the new table's DDL from `migrationStatements`, or generate it with drizzle-kit.
  - `SessionStore.createWithinLimit`, so `SessionConfig.maxSessionsPerUser` works over the drizzle session store. It runs in one `db.transaction` that first locks the user's row; a driver without transactions (D1, `mysql-proxy`) fails the call.
  - `Testing.accountActivityStoreConformance`, the `AccountActivityStore` contract as a conformance suite.
- 13a9d72: Add `AuditStore` (`./AuditStore`) for the core's tamper-evident `AuditLog`, over the new `auditRecords` and `auditCheckpoints` tables (`effect_auth_audit_records`, `effect_auth_audit_checkpoints`) in every dialect's `tables` and `migrationStatements`. It only inserts and selects; an append of a taken sequence writes nothing, so concurrent writers keep one chain. `DrizzleRowSelectFiltered.orderBy` now returns `DrizzleRowSelectOrdered`, which can still be cut by `limit`.
- 45015cc: Per-account token buckets, on by default. `Hooks.Default` now draws every password and second-factor attempt from a bucket per account, and every email and phone OTP guess from a bucket per address (capacity 5, one token a minute), before any plugin runs; an empty bucket is `RateLimitError` (`429`). The default buckets live in the process, except that `Http.make` keeps them in its `RateLimiter` when `services` has one (`Hooks.AuthenticationBucketStore`); `Hooks.layerRateLimited` keeps them in the `RateLimitStore` anywhere, `Hooks.layer` tunes them and `Hooks.Unthrottled` turns them off. `RateLimiter.takeToken` and the pure `takeFromBucket` are new.
  
  The email and phone OTP send backoff is gone: knowing an address no longer holds its owner's codes back for up to a day. `backoff` is deprecated and ignored, and the OTP stores' failure budgets are no longer written.
  
  Breaking for custom stores: `RateLimitStore` gains `takeToken` (`Testing.tokenBucketStoreConformance` checks it). `./sql` and drizzle keep buckets in the existing rate-limit table, so there is no migration.
- b5e9808: Policy conditions gain the set operators `Condition.containsAll` and `Condition.containsAny` (Cedar's `containsAll` / `containsAny`), so "the principal holds every compartment on the resource" is one condition rather than one forbid per compartment. Both need two arrays and otherwise error, so they fail closed.
  
  Read scopes now compile array checks. A binding declares an array attribute as `{ array: kind }`, and `contains`, `containsAll` and `containsAny` between it and a known set compile to the new `ReadScope.ArrayOp` predicate (`containsAll`, `containsAny`, `within`); `contains` of a scalar column in a known list compiles to equality with one of its values. `ReadScope.matches` reads array rows. `./sql`'s `readScopeWhere` renders array tests over JSON-array columns (`jsonb` `@>` on PostgreSQL, `json_each` on SQLite and D1), and effect-auth-drizzle adds `ReadScopeFilter.readScopeFilter`, which renders any compiled read scope for PostgreSQL, SQLite or MySQL.
  
  Type changes for exhaustive consumers: `Condition.Condition`, `ReadScope.Predicate` and `ReadScope.AttributeKind` each gain a member, and `ReadScope.Row` admits arrays.
- 3e52af5: Passkeys can now be post-quantum. `WebAuthnService` offers ML-DSA-65, ML-DSA-44 and ML-DSA-87 (RFC 9964; COSE -49, -48, -50) ahead of ES256, RS256 and EdDSA wherever the runtime can verify them (Node 24.7 or later, or Cloudflare Workers with the `webcrypto_modern_algorithms` flag), and verifies them at sign-in; `postQuantum: false` turns this off. A registration may now use only an algorithm the service offered. `Cipher` gains `mlDsaPublicKeyToSpkiDer` and `supportsMlDsa`, and `SpkiAlgorithm` the ML-DSA names. The `effect` peer of every package is now `^4.2.0`, the first release with ML-DSA in `effect/crypto`.
- 6420c89: User writes no longer undo a concurrent ban, demotion or SCIM deactivation. `UserServiceStore` and `ScimUserStore` gain `updateProfile` (only the named profile fields) and `updateAttributes` (only the named attribute keys, merged into the bag as it is when the write lands), and `UserService`, `AdminService`, `ScimService` and `AccountManagementService` write through them instead of writing back a user they read earlier. `ScimUserStore` drops `update`. Custom stores must implement both methods: `Auth.User.applyProfileUpdate` / `applyAttributesUpdate` are the contract as pure functions, `Testing.memoryUserUpdates` implements both over a map, and `Testing.userServiceStoreConformance` checks a store, concurrent writers included. The `./sql` and drizzle stores implement `updateAttributes` as a compare-and-set (on the bag's stored text, and on `updatedAt`, respectively), retried when another write landed first.

### Patch Changes

- d348b95: The OIDC provider, device grant, dual-authorization and SAML replay records now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`.
  
  Breaking: these fields and arguments change type from `number` to `DateTime.Utc`.
  
  - `OidcClient.createdAt` / `updatedAt`; `createdAt` / `expiresAt` on `OidcAuthorizationCode` and `OidcToken`, and `OidcToken.absoluteExpiresAt`; `OidcConsent.createdAt` / `updatedAt`; `OidcAccessTokenInfo.expiresAt`; the `expiresAt` that `OidcJwtReplayStore.claim` takes.
  - `DeviceAuthorizationRecord.createdAt` / `expiresAt` / `lastPolledAt` (a request not yet polled holds the new `NEVER_POLLED`, the epoch), `DevicePollTouch.lastPolledAt`, `DeviceAuthorizationStore.settle`'s `now`, and `DeviceAuthorizationRequest.expiresAt`.
  - `DualAuthorizationRequest.createdAt` / `expiresAt` / `decidedAt`, `Approval.approvedAt` / `authenticatedAt`, `Settlement.decidedAt`, and the `now` of `DualAuthorizationStore.listPending` / `addApproval` / `settle`, `applyApproval` and `applySettlement`.
  - `SamlReplayRecord.createdAt` / `expiresAt`.
  
  A store implemented outside this package converts at its boundary (`DateTime.makeUnsafe(ms)` in, `DateTime.toEpochMillis` out). Stored data and wire formats are unchanged: `./sql` keeps epoch milliseconds, the OAuth client resource and RFC 7591 response keep their numbers, and `approvalContext` still hands the policy kernel epoch milliseconds.
- 138f79e: API keys, OAuth account links, multi-factor enrolments, passkeys and JWT signing keys now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`.
  
  Breaking: these fields and arguments change type from `number` to `DateTime.Utc`.
  
  - `ApiKey.createdAt` / `updatedAt` / `expiresAt` / `lastUsedAt` / `lastRefillAt`; `ApiKeyUpdate.expiresAt` / `lastRefillAt`; `ApiKeyUse.usedAt` and its `refill.from` / `refill.to`.
  - `OAuthAccount.createdAt` / `updatedAt` / `expiresAt`.
  - `MultiFactorRecord.createdAt` and `WebAuthnCredential.createdAt`.
  - `JwtKeyPair.createdAt` / `retiredAt`, `GeneratedJwtKeyPair.createdAt`, the `retiredAt` that `JwtKeyStore.retire` takes, `JwtSignResult.expiresAt`, and `Signer.SignerKey.retiredAt`.
  
  A store or signer implemented outside this package converts at its boundary (`DateTime.makeUnsafe(ms)` in, `DateTime.toEpochMillis` out). Stored data and wire formats are unchanged: `./sql` and the drizzle stores keep their columns, and the `api-keys`, `passkeys` and `tokens` resources keep epoch milliseconds. `PATCH /api-keys/:id` now refuses an `expiresAt` outside the range of a date with `400`.
- 6a3f583: A store that compares strings loosely (MySQL's default `utf8mb4_0900_ai_ci`) no longer leaks or aliases organization data. `OrganizationService` keeps only invitations addressed to exactly the address it looked up, so `GET /invitations` never lists `josé@…`'s invitation to the holder of `jose@…`, and only a custom role named exactly as asked, so `Owner` never stands in for `owner`. The drizzle MySQL tables declare those columns (invitation `email` and `role`, member `role` and `previous_role`, `default_role`, custom role `role`, domain `domain`) `utf8mb4_bin`; tables created earlier keep their collation until altered (the Drizzle guide has the statement). Drizzle's `IdentifierStore.replace` now releases the old identifier with a compare-and-swap and takes its claim back when it loses, so two concurrent email-change confirmations no longer leave the account holding both new addresses. `Testing.identifierStoreConformance` gains a concurrent-replace case.
- 9930ff5: The first proof of an address now removes every pending grant the earlier holder could come back with, not only their credentials: an approved device grant not yet polled, an OIDC authorization code not yet exchanged, a one-time token, a password-reset token and a pending email-change or deletion token. A ban and SCIM deactivation (`revokeStandingAccess`) also remove the device grants, OIDC codes and one-time tokens, and deleting a user deletes them.
  
  A password reset is now a mailbox proof like the others: on an unverified address it runs the first proof before writing the new password, so a squatter's API keys, passkeys, OAuth links and multi-factor enrolment go, and it refuses a link once the account no longer holds the address it was sent to.
  
  Breaking for custom stores: `DeviceAuthorizationStore`, `OidcCodeStore` and `OneTimeTokenStore` each require a `deleteByUserId` (for one-time tokens, by `subject`). The memory stores, the Drizzle `DeviceAuthorizationStore` and the `./testing` conformance suites cover it.
- a42b9e3: Organization, SCIM and SSO connection records now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`.
  
  Breaking: these fields change type from `number` to `DateTime.Utc`.
  
  - `Organization.createdAt`; `Member.createdAt`; `Invitation.createdAt` / `expiresAt` / `sentAt`; `Team.createdAt` / `updatedAt`; `TeamMember.createdAt`; `OrgRole.createdAt` / `updatedAt`; `OrganizationDomain.createdAt` / `verifiedAt`.
  - `ScimConnection.createdAt` / `lastUsedAt`; `ScimUserResource` and `ScimGroupResource` `createdAt` / `updatedAt`.
  - `OidcSsoProvider.createdAt` and `SamlSsoProvider.createdAt`.
  
  A store implemented outside this package converts at its boundary (`DateTime.makeUnsafe(ms)` in, `DateTime.toEpochMillis` out). Stored data and wire formats are unchanged: `./sql` and the drizzle stores keep their columns, the JSON:API resources keep epoch milliseconds, and SCIM `meta` keeps its ISO timestamps.
- e8a6569: Users, sessions and identifiers now hold their instants as `DateTime.Utc` rather than `Date`, read from `Clock` through `DateTime.now`. This finishes moving every record instant in the core to `DateTime.Utc`.
  
  Breaking: these fields and arguments change type from `Date` to `DateTime.Utc`.
  
  - `Types.User.createdAt` / `updatedAt`; `Types.Session.expiresAt` / `createdAt` / `lastActivityAt`; `Identifier.verifiedAt` / `createdAt`, the `verifiedAt` that `IdentifierStore.setVerified` takes, and `NewUserIdentifier.verifiedAt`.
  - `UserProfileUpdate.updatedAt`, `UserAttributesUpdate.updatedAt`, `SessionTouch.lastActivityAt` / `expiresAt` and `SessionLimit.now`.
  - `AccountActivityStore`'s `recordSignIn` instant, `lastSignIn` result, `IdleAccountQuery.before` and `IdleAccount.lastSignInAt`.
  - `TemplateLink.createdAt` and `makeLink`'s `now`, `ClientCertificateIdentity.notAfter`, `CloudflareAccessIdentity.issuedAt` / `expiresAt`, the impersonation hooks' `expiresAt`, `Testing.fixtureEpoch`, `Testing.sessionFor`'s `now` and `RunAs`'s `toUser` `now`.
  
  A store implemented outside these packages converts at its boundary (`DateTime.makeUnsafe(ms)` or `DateTime.fromDateUnsafe(date)` in, `DateTime.toEpochMillis` or `DateTime.toDateUtc` out). Stored data and wire formats are unchanged: `./sql`, the key-value stores and the drizzle stores keep their columns, and the `users`, `sessions`, `identifiers` and `second-factor-challenges` resources keep epoch milliseconds, now decoded to `DateTime.Utc` (`RemoteSession` included).
- 8d37eee: The single-use token and challenge records now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`, so `TestClock` drives them.
  
  Breaking: these fields change type from `number` to `DateTime.Utc`.
  
  - `createdAt` / `expiresAt` on `MagicLinkToken`, `PasswordResetToken`, `EmailVerification`, `OneTimeTokenRecord`, `AccountToken`, `EmailOtpRecord`, `PhoneOtpRecord`, `OtpSecondFactorRecord`, `PendingMultiFactor`, `OAuthState` and `TrustedDeviceRecord`.
  - `expiresAt` on `WebAuthnChallenge`, the registration and authentication challenges, `MultiFactorChallenge`, `SecondFactorChallenge`, `GoogleOneTapNonceEntry` (and `GoogleOneTapNonceStore.create`'s second argument), and the results of `EmailVerificationService.createVerification` / `resendVerification`, `AccountManagementService`'s requests and `TrustedDeviceService.issue`.
  - `OtpFailures.lastFailureAt`, and the `at` of the OTP stores' `recordFailure`.
  
  A store implemented outside this package converts at its boundary (`DateTime.makeUnsafe(millis)` in, `DateTime.toEpochMillis` out). What is stored does not change: `./sql` columns and `KeyValueStore` records keep epoch milliseconds, and the wire formats keep their numbers. Sessions, users and the credential records (API keys, passkeys, OAuth accounts, the multi-factor enrolment) are unchanged here.
- Updated dependencies [ff6e2ef]
- Updated dependencies [c9fe22f]
- Updated dependencies [5da7282]
- Updated dependencies [2712b52]
- Updated dependencies [d348b95]
- Updated dependencies [94e08d5]
- Updated dependencies [e9822da]
- Updated dependencies [59fa706]
- Updated dependencies [138f79e]
- Updated dependencies [867ddf0]
- Updated dependencies [114fc40]
- Updated dependencies [3f997bb]
- Updated dependencies [22912d9]
- Updated dependencies [6a3f583]
- Updated dependencies [ca1085d]
- Updated dependencies [c572ba4]
- Updated dependencies [90b0f1a]
- Updated dependencies [7182848]
- Updated dependencies [5d2763e]
- Updated dependencies [28985ab]
- Updated dependencies [7438828]
- Updated dependencies [54dd0ed]
- Updated dependencies [9930ff5]
- Updated dependencies [3d0546a]
- Updated dependencies [dc00769]
- Updated dependencies [4070981]
- Updated dependencies [cc2caa7]
- Updated dependencies [055a0ff]
- Updated dependencies [36a0fa3]
- Updated dependencies [6ce55ed]
- Updated dependencies [552f6b8]
- Updated dependencies [ccfee2e]
- Updated dependencies [245637d]
- Updated dependencies [c944324]
- Updated dependencies [416658e]
- Updated dependencies [fd27251]
- Updated dependencies [490f2e0]
- Updated dependencies [bea0304]
- Updated dependencies [26750ab]
- Updated dependencies [612c5e1]
- Updated dependencies [22b7743]
- Updated dependencies [a42b9e3]
- Updated dependencies [b924505]
- Updated dependencies [bb62c1d]
- Updated dependencies [bac4dbb]
- Updated dependencies [771f991]
- Updated dependencies [0880509]
- Updated dependencies [68864c2]
- Updated dependencies [45015cc]
- Updated dependencies [377a266]
- Updated dependencies [b5e9808]
- Updated dependencies [3e52af5]
- Updated dependencies [fdc7bb8]
- Updated dependencies [d0428c9]
- Updated dependencies [fc22e68]
- Updated dependencies [be7cc0d]
- Updated dependencies [bcc01b1]
- Updated dependencies [230fa75]
- Updated dependencies [f6253a5]
- Updated dependencies [d372b26]
- Updated dependencies [6fba4fa]
- Updated dependencies [a17430d]
- Updated dependencies [05d155b]
- Updated dependencies [2d47a9b]
- Updated dependencies [62263e2]
- Updated dependencies [dbbb582]
- Updated dependencies [5111073]
- Updated dependencies [5c872b0]
- Updated dependencies [e8a6569]
- Updated dependencies [31268f5]
- Updated dependencies [527ed92]
- Updated dependencies [2965007]
- Updated dependencies [1986afa]
- Updated dependencies [65b7a71]
- Updated dependencies [8d37eee]
- Updated dependencies [83ad5e1]
- Updated dependencies [642c508]
- Updated dependencies [ad30bcb]
- Updated dependencies [a705dc1]
- Updated dependencies [56391c4]
- Updated dependencies [2d44c44]
- Updated dependencies [934d5c7]
- Updated dependencies [ff549cc]
- Updated dependencies [6420c89]
- Updated dependencies [4f55917]
- Updated dependencies [9c60c55]
- Updated dependencies [45cd5e6]
- Updated dependencies [b7da2b9]
- Updated dependencies [eeddea7]
- Updated dependencies [36054f1]
  - @thomasfosterau/effect-auth@0.13.0

## 0.9.0

### Minor Changes

- 36735ea: Add a Drizzle `DeviceAuthorizationStore`, so the RFC 8628 device grant runs on PostgreSQL, SQLite or MySQL. Each dialect gains a `deviceAuthorizations` table (`effect_auth_device_authorizations`, in `migrationStatements` too), and `defineDeviceAuthorizationTable` maps the store onto an application's own table. `settle` and `claimApproval` stay atomic without `RETURNING`: a read, then one conditional write whose affected-row count decides.
  
  The core's `./testing` adds `deviceAuthorizationStoreConformance`, which checks that concurrent decisions land once, that a poll never undoes a decision, and that an approved request is claimed by exactly one caller.

### Patch Changes

- Updated dependencies [57fa0fd]
- Updated dependencies [36735ea]
  - @thomasfosterau/effect-auth@0.12.0

## 0.8.0

### Minor Changes

- 3138a44: `defineSchema` no longer needs an `identifiers` mapping. An application whose `users` row holds the login address (`SingleTableIdentifierStore`) leaves it out and maps only sessions and users. The drizzle `IdentifierStore`, and so `Layers.layer` and `Requests`, dies at layer build with a `SchemaMappingError` over a mapping without one.
  
  **Breaking** for code that reads a resolved schema: `AuthSchema.identifiers` is now an `Option<IdentifierSchema>`.

### Patch Changes

- Updated dependencies [28615db]
- Updated dependencies [76a2188]
  - @thomasfosterau/effect-auth@0.11.0

## 0.7.0

### Minor Changes

- a37a1a3: Add `OrganizationStore` (`layer`, `domainLayer`): organizations, memberships, invitations, teams, custom roles and domain claims over seven new `effect_auth_*` tables in each dialect's `tables` and `migrationStatements`. Existing databases need the new DDL applied.

### Patch Changes

- Updated dependencies [4ce6b39]
  - @thomasfosterau/effect-auth@0.10.0

## 0.6.0

### Minor Changes

- 542a86d: `ApiKeyStore`, `TokenStore` and `RateLimitStore` can run over an application's own tables. `defineApiKeyTable`, `defineTokenTable` and `defineRateLimitTable` map one table each, field by field and checked at the type level like `defineSchema`, and each store's `make` / `layer` (and `RateLimitStore.purgeExpired`) accepts the result in place of a dialect's `Tables`. An application can then give `user_id` its own key type and a foreign key into its `users` table, so deleting a user cascades to their API keys and pending tokens in the database.
- fc105b5: `UserStore.makeToUser` is renamed `UserStore.userFromRow`. It builds a row decoder, not a service, and a `make*` name reads as a service constructor.
- aa4e451: **Breaking:** every package follows Effect's export layout. The root barrel re-exports each public module as a PascalCase namespace and nothing flat, and each module is also its own PascalCase subpath.
  
  - `@thomasfosterau/effect-auth`: `Auth.SessionService` becomes `Auth.SessionService.SessionService`, `Auth.User` (the record) becomes `Auth.Types.User`, and `Auth.AuthError` becomes `Auth.Errors.AuthError`. A named import moves to its module's subpath: `import { SessionService } from "@thomasfosterau/effect-auth/SessionService"`.
  - The cluster subpaths are PascalCase: `./Email`, `./OAuth`, `./Password`, `./Plugins`, `./MultiFactor` and `./Ladder` replace `./email`, `./oauth`, `./password`, `./plugins`, `./multifactor` and `./ladder`. The subpaths that gate an optional peer or a runtime stay as they are: `./http`, `./client`, `./client/atoms`, `./client/testing`, `./sql`, `./saml`, `./scrypt` and `./testing`.
  - `utils` is now the `Normalize` module (`Auth.Normalize.normalizeEmail`).
  - Each adapter's root exports one namespace per module, for example `Drizzle.Layers.layer`, `Drizzle.Database.databaseLayer`, `SvelteKit.Handle.handle`, `Argon2.Argon2.argon2Hasher`, `AuthD1.Storage.layer` and `Postgres.Postgres.layer`. Each module is also a subpath (`@thomasfosterau/effect-auth-drizzle/Layers`).
- f0e7e63: **Breaking:** options objects spell an optional member `readonly x?: T`, without `| undefined`, as in the core. Under `exactOptionalPropertyTypes`, a caller holding a value that may be `undefined` leaves the key out instead of passing `x: undefined`. This covers the SvelteKit `handle` and credential-action options, the Drizzle column maps and store options, the Argon2 cost options and the D1 client's `spanAttributes`.
- 4db7b04: **Breaking:** the Drizzle stores follow the core's new store contracts and answer a miss with `Option.none()` instead of `null`. The batched `Requests.getSession`, `Requests.getUser` and `Requests.getIdentifierByValue` (and their `GetSession`, `GetUser` and `GetIdentifierByValue` request classes) now resolve to an `Option`, and so does `TokenStore`'s `get`, `consume` and `getLatestByUserId`.
- c7ab90c: `ownedListFilter` renders the group and moderation axes. `OwnedColumns` gains optional `unapproved` and `group` columns. With `unapproved`, every arm but the owner's also requires `unapproved = false`. With `group`, a signed-in member also lists published `group` rows whose group is in their group set, nested as a `group IN (SELECT …)` subquery. The new `isMemberLayer({ isMember, groupsQuery })` provides `Auth.OwnedAccess.IsMember` over an application's membership table. A table without these columns lists as before.

### Patch Changes

- 9b2c5ce: Effect idioms audit.
  
  **Breaking:**
  
  - `Authorizer.layer` and `Rbac.layer` fail with the new `Authorizer.PolicyValidationError` (a `Schema.TaggedError`) when a policy does not validate, instead of an `AuthError` subclass. Match on `_tag === "PolicyValidationError"` rather than `instanceof AuthError`, and widen a layer's annotated error type to include it.
  - The SQL RBAC reads (`readRbacPolicies` and `makeRbacEntityResolver`'s `resolve`) fail with `AuthError` on a database failure instead of dying, so `readRbacPolicies` now has an `AuthError` error channel. Handle it where you build the `Authorizer` from it.
  - The Argon2 hashers (`Password.argon2Hasher` and the argon2 package's `argon2Hasher`) throw `Password.Argon2ConfigError` instead of a `RangeError` for a configuration whose hashes would not verify. Catch it by class or by `_tag`.
  
  **Other changes:**
  
  - The argon2 hasher draws salts from a `SecureRandom` service. Its new `random` option takes one, and it defaults to core's Web Crypto `PlatformCrypto.instance`.
  - Generated user, identifier and policy-link ids are UUIDv4s from `SecureRandom` rather than `crypto.randomUUID`. They have the same format as before.
- e9c5876: Import every Effect module from its own entry point (`effect/Effect`, `effect/Layer`, …) rather than the `effect` barrel. The emitted `dist/` and `.d.ts` change their import specifiers only; no API or behaviour changes.
- e5e7a09: Every error is now a `Schema.TaggedError` class instead of a `Data.TaggedError`. Tags, fields and `code`s are unchanged, but constructing an error now validates its fields, and each class has a schema you can encode or decode it with. `CloudflareAccessFailure` is now a schema as well as a type.
- cbbacba: Shorten each package README to what the package is, how to install it, one example, its entry points and links. The detail moved, unchanged, to guides under `docs/guides/` in the repository: getting started, authorization, sign-in methods, abuse protection, the HTTP API, storage, the browser client reference, SAML, testing, Drizzle, Svelte, SvelteKit, Alchemy and Argon2id.
- 5e2f119: Shorten the module doc comments to a few lines each. Consumer detail they held now sits on the export it describes: the `SamlVerifier` checks, what a `defineSchema` table must satisfy, and runnable examples on `Guard.requireSystem`, `OwnedAccess.make`, `Delivery`, `TrustedDevice`, `Messages`, `OrganizationEntities` and `RateLimitPersistence`.
- Updated dependencies [6c618f1]
- Updated dependencies [511357b]
- Updated dependencies [8c41d26]
- Updated dependencies [839deb6]
- Updated dependencies [d3afdec]
- Updated dependencies [aeaa5f0]
- Updated dependencies [afa3c31]
- Updated dependencies [70c2c8e]
- Updated dependencies [4c8b37c]
- Updated dependencies [9a79494]
- Updated dependencies [03f4aff]
- Updated dependencies [b5c935d]
- Updated dependencies [c9e519b]
- Updated dependencies [9b2c5ce]
- Updated dependencies [65bc383]
- Updated dependencies [f546e14]
- Updated dependencies [4189a4f]
- Updated dependencies [6ed0d73]
- Updated dependencies [7dd6f0d]
- Updated dependencies [390d0eb]
- Updated dependencies [5158442]
- Updated dependencies [bc22d09]
- Updated dependencies [c9e09af]
- Updated dependencies [934eebe]
- Updated dependencies [666cb31]
- Updated dependencies [342aa55]
- Updated dependencies [e0c9f41]
- Updated dependencies [c7998b9]
- Updated dependencies [8feb236]
- Updated dependencies [e9c5876]
- Updated dependencies [aa4e451]
- Updated dependencies [605f0fa]
- Updated dependencies [2d7dc18]
- Updated dependencies [692c5b6]
- Updated dependencies [bdda509]
- Updated dependencies [4da18de]
- Updated dependencies [c7f3e0b]
- Updated dependencies [9f9c278]
- Updated dependencies [9213fe2]
- Updated dependencies [8b47bd6]
- Updated dependencies [6fbfa58]
- Updated dependencies [67435fc]
- Updated dependencies [93a21c7]
- Updated dependencies [3aaae40]
- Updated dependencies [4db7b04]
- Updated dependencies [acf056e]
- Updated dependencies [c1e3933]
- Updated dependencies [2cbe703]
- Updated dependencies [4481724]
- Updated dependencies [e5e6c5c]
- Updated dependencies [87ce3d0]
- Updated dependencies [8c6a234]
- Updated dependencies [36828f4]
- Updated dependencies [9bb8e23]
- Updated dependencies [898eb41]
- Updated dependencies [8024bd1]
- Updated dependencies [c269ca8]
- Updated dependencies [7b2a431]
- Updated dependencies [e803edb]
- Updated dependencies [5854245]
- Updated dependencies [e5e7a09]
- Updated dependencies [d95f411]
- Updated dependencies [8e0db08]
- Updated dependencies [ce726c4]
- Updated dependencies [cbbacba]
- Updated dependencies [1bb5c77]
- Updated dependencies [05adb89]
- Updated dependencies [afa3c31]
- Updated dependencies [5e2f119]
- Updated dependencies [4148b2a]
- Updated dependencies [d863f61]
- Updated dependencies [e089e8c]
  - @thomasfosterau/effect-auth@0.9.0

## 0.5.1

### Patch Changes

- 4e5dfed: `defineSchema` throws the new `SchemaMappingError` when `users.promoted` maps an attribute onto a column already mapped to a fixed field (`id`, `name`, `image`, `passwordHash`; `createdAt`, `updatedAt` and the attribute bag are already refused by the types). Before, `UserServiceStore.update` and `EmailPasswordStore.createUser` wrote the attribute over that column, or set it to `NULL` when the attribute was absent.
- Updated dependencies [f3e1da7]
- Updated dependencies [7635b1e]
- Updated dependencies [3fa7b9a]
- Updated dependencies [7d4de4b]
  - @thomasfosterau/effect-auth@0.8.0

## 0.5.0

### Minor Changes

- db2a726: Slide a session's expiry atomically. **Breaking for bring-your-own `SessionStore`s:** the contract gains a required `touch(sessionId, { lastActivityAt, expiresAt })`, which sets those two fields, and nothing else, on a session that still exists and has not expired at `lastActivityAt`, and returns the stored session, or `null` when none matched. `SessionService.validateSession` now refreshes through it instead of writing the whole session back from its read. Before this, the refresh undid a concurrent change to the session's attributes (an organization switch, an elevation), and a store whose `update` upserts brought back a session signed out meanwhile. A session revoked between the read and the refresh is now refused with `SessionNotFoundError`. `SessionTouch` is exported.
  
  `./sql` implements `touch` as one `UPDATE … WHERE … RETURNING`, and the memory stores in `./testing` implement it too. `sessionStoreConformance` gains cases for it.
  
  effect-auth-drizzle's `SessionStore` implements `touch` as one guarded `UPDATE`, then reads the row back when the driver's affected-row count shows a match, so it needs no `RETURNING` on MySQL. On MySQL that count must be the matched rows, which is mysql2's default.

### Patch Changes

- Updated dependencies [db2a726]
- Updated dependencies [93a9153]
  - @thomasfosterau/effect-auth@0.7.0

## 0.4.0

### Minor Changes

- c5bf0f2: Spend API key uses atomically. **Breaking for bring-your-own `ApiKeyStore`s:** the contract gains a required `recordUse(id, use)`, which spends one use in one atomic step and returns the stored record, or `null` when the key is unknown, disabled, expired, exhausted, or its refill baseline moved. It changes only `remaining`, `lastRefillAt`, `lastUsedAt` and `updatedAt`. `ApiKeyService.verify` and `verifyWithRateLimit` now spend through it instead of writing the whole record back from their read. Before this, a verify in flight undid an owner's concurrent disable, permission change or new expiry, and concurrent verifies of a key with one use left all passed. When the spend loses a race, the service re-reads the key and re-checks it.
  
  `./sql` implements `recordUse` as one `UPDATE … WHERE … RETURNING`, and the memory stores through the new `applyApiKeyUse`, which is the contract as a pure function. `apiKeyStoreConformance` gains cases for `recordUse`, a concurrent one included.
  
  effect-auth-drizzle's `ApiKeyStore` implements `recordUse` as one guarded `UPDATE` with `remaining` computed in SQL, then reads the row back when the driver's affected-row count shows a match, so it needs no `RETURNING` on MySQL. On MySQL that count must be the matched rows, which is mysql2's default.
- 1704b6b: Spend every single-use token atomically. Concurrent redemptions of one magic link, password-reset or email-verification token, one-time token, OIDC authorization code or consent request, or pending second-factor challenge could all succeed (two sessions, two password writes, two token sets for one code), two concurrent refreshes could fork an OIDC refresh family, and one TOTP or backup code could be accepted twice across challenges.
  
  **Breaking for bring-your-own stores.** `EmailVerificationStore`, `PasswordResetStore`, `MagicLinkStore`, `OneTimeTokenStore`, `OidcCodeStore`, `OidcTokenStore` and `PendingMultiFactorStore` gain a required `consume(key)`: an atomic get-and-delete that returns the record, or `null` when there is none, so of concurrent callers only one receives it. `MultiFactorStore` gains the required compare-and-sets `useTotpCounter(userId, counter)` and `useBackupCode(userId, codeHash)`, which resolve to whether the call spent the step or code and never recreate a deleted enrolment. `get` and `delete` stay. The services spend with these and refuse a `null` or `false` as an invalid token or code; the refresh grant answers a token a concurrent refresh rotated first with `invalid_grant`. `EmailVerificationService.burnToken` now fails with `EmailVerificationError` when the token is already spent.
  
  `./sql` implements each `consume` as one `DELETE … RETURNING` and the two spends as compare-and-set `UPDATE … RETURNING`s (D1 and Alchemy Postgres included); the `KeyValueStore` stores serialize `consume` under a store-owned semaphore (atomic per process only); `Testing.memoryStores` implements them all. effect-auth-drizzle's `EmailVerificationStore` and `PasswordResetStore` implement `consume` on every dialect by reading the row, deleting it and returning it only when the `DELETE` reports an affected row (MySQL has no `RETURNING`). `./testing` adds `magicLinkStoreConformance`, `oneTimeTokenStoreConformance` and `oidcCodeStoreConformance`, and the email-verification, password-reset, OIDC-token, pending-multi-factor and multi-factor suites gain concurrent-redemption cases.
- fa1eacb: Require Node.js 22 or later (`engines.node` is now `>=22`); Node.js 20 is end-of-life.

### Patch Changes

- 93c2ff0: Tighten doc comments: drop history and issue references.
- Updated dependencies [c5bf0f2]
- Updated dependencies [1704b6b]
- Updated dependencies [1a1bb2d]
- Updated dependencies [d8c7881]
- Updated dependencies [93c2ff0]
- Updated dependencies [167ef03]
- Updated dependencies [fa1eacb]
- Updated dependencies [a25f872]
  - @thomasfosterau/effect-auth@0.6.0

## 0.3.0

### Minor Changes

- c0f9b73: Bounded purges for a cron with a CPU budget (#729). `@thomasfosterau/effect-auth/sql` adds `purgeExpiredWith({ limit })`: `purgeExpired` with each table's `DELETE` capped at `limit` rows (magic links, email OTPs and rate-limit rows alike), reporting the counts so a caller can loop until they are `0`. `RateLimitStore.purgeExpired(tables, { limit })` in `@thomasfosterau/effect-auth-drizzle` caps its `DELETE` the same way on PostgreSQL, SQLite and MySQL (through a derived table, which MySQL accepts inside `IN`) and still returns nothing. Omitting `limit` keeps the unbounded purge; a `limit` that is not a positive integer fails with `AuthError`.
- ca639d5: Deleting a user now deletes everything the account holds (#601). `AccountManagementService.confirmAccountDeletion`, `AdminService.removeUser`, `AnonymousService.linkAccount` and `UserService.deleteUser` run one purge: every user-keyed credential and token store present where the service's layer is built deletes that user's rows (OAuth links and their provider tokens, passkeys, API keys, the TOTP enrolment and backup codes, trusted devices, OIDC-provider tokens and consents, pending password resets, email verifications and account-management tokens), the unspent magic links and email / phone one-time codes sent to the user's addresses are deleted (keyed by address, they would otherwise sign their holder into the next account to claim it), then the sessions are revoked, then the identifiers are deleted (`removeUser` used to leave them, so the address stayed claimed; it can now sign up again), and the user row goes last, so a failure leaves the user rather than rows naming a missing one. No foreign keys are added; wrap the call in your stores' transaction (`sql.withTransaction` on `./sql`) to make it atomic. `ApiKeyService.verify` and `verifyWithRateLimit` now answer `Invalid API key` for a key whose owner no longer exists.
  
  Breaking for bring-your-own stores and for layer wiring:
  
  - `ApiKeyStore`, `OAuthAccountStore`, `MultiFactor.CredentialStore` and `OidcConsentStore` gain a required `deleteByUserId(userId)`, which deletes that user's rows only (a no-op for a user with none). `MultiFactorStore.delete(userId)` is its per-user delete, unchanged.
  - **`ApiKeyService` now requires `UserStore`** in its layer's context (it reads the key's owner on every verify). `Testing.apiKeyServiceLayer` takes `users` (seed the owners of the keys a test verifies) and provides `UserStore`.
  - **`UserService.deleteUser` now deletes the whole account**, through the new `AccountDeletion` service: provide `accountDeletionLayer` (it needs `UserServiceStore`, `IdentifierStore` and `SessionService`, and clears whichever credential stores are in its context) where `UserService` is built. Without it, `deleteUser` fails with `AuthError` and deletes nothing; it no longer deletes the user row alone.
  - `./sql`: `UserServiceStore.delete` also deletes the user's `auth_user_roles` rows, in one transaction; the API key, OAuth account and passkey stores implement `deleteByUserId`.
  - `./testing`: `memoryStores` also provides `UserServiceStore`, `CredentialStore` and `AccountManagementStore` (`memoryUserServiceStore`, `memoryCredentialStore`, `memoryAccountManagementStore`), and new conformance suites check every per-user delete: `oauthAccountStoreConformance`, `credentialStoreConformance`, `multiFactorStoreConformance`, `trustedDeviceStoreConformance`, `oidcTokenStoreConformance`, `oidcConsentStoreConformance`, `emailVerificationStoreConformance`, `passwordResetStoreConformance`, `accountManagementStoreConformance`, and a case in `apiKeyStoreConformance`.
  
  `@thomasfosterau/effect-auth-drizzle`: `ApiKeyStore` implements `deleteByUserId` (one `DELETE`), as the core contract now requires.
- 53ebf83: Drop drizzle-orm 0.4x: the `drizzle-orm` peer range is now `>=1.0.0-rc.5 <2`, and the published declarations are built against drizzle-orm 1.0 (#735). Before, the `.d.ts` was emitted against 0.45, so on 1.0 the exported tables (`Pg.identifiersTable` and the rest) failed `defineSchema`'s column mapping and the application's own queries, and `databaseLayer` named database classes 1.0 does not export, so it accepted anything. `databaseLayer` now takes 1.0's `PgAsyncDatabase`, `SQLiteAsyncDatabase` and `MySqlAsyncDatabase` (and the transaction handles that extend them), and the row and insert types read through `InferSelectModel` / `InferInsertModel`. Applications on 0.44 or 0.45 stay on 0.2.x, or move to drizzle-orm 1.0.
- ce9e0fa: Add `UserServiceStore`, the drizzle-backed `Auth.UserServiceStore` that `UserService`, `AccountManagementService` and `AdminService` need, so `Http.make`'s services can run on Drizzle (#728). `UserServiceStore.layer(schema)` takes a dialect's tables or a `defineSchema` mapping; `get` reads through `UserStore`'s projection, `update` writes the user's name, image, `updatedAt` and attributes (promoted attributes to their own columns) in one `UPDATE`, and `delete` removes the user row, with the semantics of core's `/sql` store. Merge it beside `Drizzle.layer()` like the other stores beyond sign-in.

### Patch Changes

- Updated dependencies [efad4fb]
- Updated dependencies [c0f9b73]
- Updated dependencies [ca639d5]
- Updated dependencies [1f75f76]
- Updated dependencies [6f37516]
- Updated dependencies [05f7c10]
- Updated dependencies [90e1793]
  - @thomasfosterau/effect-auth@0.5.0

## 0.2.1

### Patch Changes

- Updated dependencies [2a2252c]
- Updated dependencies [6b7ffa8]
  - @thomasfosterau/effect-auth@0.4.0

## 0.2.0

### Minor Changes

- 9b63f86: **Security hardening (#631):** every adapter now depends on `@thomasfosterau/effect-auth` through a caret range (`^0.x.y`) instead of an exact pin. A consumer who upgrades the core within a minor (say, for a security patch) gets one copy of it, and no adapter keeps running a nested, unpatched core of its own. Under 0.x a caret range covers one minor, so the adapters are released with every core minor.
  
  **effect-auth-drizzle (#635):** the `drizzle-orm` peer range is bounded to the tested lines, `>=0.44.0 <0.46.0 || >=1.0.0-rc.5 <2`, and a new drizzle minor joins it once CI has run against it. The unused optional `@types/pg` peer is dropped.
- bb4b527: Add Drizzle implementations of `EmailPasswordStore` (with `PasswordResetUserStore`), `ApiKeyStore`, `RateLimitStore`, and the email-verification and password-reset token stores (#675), so sign-up, sign-in, password reset, email verification, API keys and rate limiting run on Drizzle alone.
  
  - New store namespaces: `EmailPasswordStore` (`layer`, `passwordResetUserLayer`, `make`), `ApiKeyStore` (`layer`, `make`), `RateLimitStore` (`layer`, `make`) and `TokenStore` (`emailVerificationLayer`, `passwordResetLayer`, `layer` for both, `makeEmailVerificationStore`, `makePasswordResetStore`). Each takes a dialect's `tables` and defaults to `Pg.tables`; `EmailPasswordStore` also takes a `defineSchema` mapping.
  - Three new default tables in every dialect, built by `defineTables` and covered by `migrationStatements` / `migrationSql`: `effect_auth_api_keys` (unique on `key_hash`), `effect_auth_rate_limits` and `effect_auth_tokens` (one table for both token kinds, by `purpose`). `Pg` / `Sqlite` / `MySql` export them as `apiKeysTable`, `rateLimitsTable` and `tokensTable`. `TableNames` gains `apiKeys`, `rateLimits` and `tokens`, and `Tables` the three tables; re-run `migrationSql()` (or drizzle-kit) to create them.
  - `RateLimitStore.increment` is atomic per statement: it re-opens an expired window, then upserts the count (`ON CONFLICT ... RETURNING` on PostgreSQL and SQLite, `ON DUPLICATE KEY UPDATE` and a read-back on MySQL).
  - `defineSchema`'s users entry takes an optional `passwordHash` column for `EmailPasswordStore`; `UserStore` still never selects it. `EmailPasswordStore.createUser` writes promoted attributes to their columns.
  - `AuthDatabase`'s `insert().values()` now returns `DrizzleInsertValues`, which describes the two upsert spellings.
- 9598882: Attribute, metadata and claims bags are typed as JSON (#443). The core exports `Json` and `JsonObject` (Effect's `Schema.Json` / `Schema.JsonObject`, as types and as schemas), and `Attributes` is now `JsonObject` (was `Record<string, unknown>`). The same type replaces `Record<string, unknown>` for user and session `attributes` and every `sessionAttributes` option, API-key, organization, OIDC-client and one-time-token `metadata`, JWT claims (`definePayload`, `sign`'s extra claims, `verify`, `RemoteJwksVerifier.verify`) and JWKs (`JwtKeyPair.publicKeyJwk`, `Jwks.keys`), Google One Tap `claims`, `OAuthUserInfo`'s extra fields and `mapProfile`'s input, the OIDC provider's `userinfo` and metadata documents, and `Messages` params; the HTTP tier's `Attributes`, `ClaimsView` and `JwksView` schemas validate JSON. In effect-auth-drizzle, the attribute columns are `$type<Auth.JsonObject>()` and `defineSchema`'s `attributes` mappings expect that type. The stores already persisted these bags as JSON, so nothing changes at runtime for JSON values.
  
  Migration: a value in one of these bags must be JSON: a string, a number, a boolean, `null`, or arrays and objects of those. Convert anything else before it goes in: a `Date` to an ISO string or epoch milliseconds, a class instance to a plain object, and leave a key out instead of setting it to `undefined`; functions, `Map`s, `Set`s and `bigint`s have no JSON form. A value read out of a bag is now `Json` rather than `unknown`, so narrow it (`Predicate.isString`, …) before use. An `interface` is not assignable to `JsonObject` (it has no index signature); declare the bag's shape with a `type` alias instead. A drizzle table your app defines writes `jsonb().$type<Auth.JsonObject>()` (or `json()` / `text({ mode: "json" })`) for its attribute bag. `./testing`'s `viewerLayerAs` default `toUser` now copies only the viewer's JSON-valued fields into `attributes`.
- 7a651a3: Security fix (#602): identifier lookups no longer resolve a different account when the database compares strings loosely.
  
  On MySQL the identifiers table's `value` column used the server's default collation (`utf8mb4_0900_ai_ci` on MySQL 8), which is case-, accent- and width-insensitive. A password reset or magic link requested for a look-alike address such as `bob@exämple.com` (an IDN domain an attacker holds) found `bob@example.com`'s identifier, so the reset token for Bob's account was mailed to the attacker's address. PostgreSQL and SQLite compare bytes and were not affected.
  
  **effect-auth-drizzle (schema change).** `MySql.tables.identifiers.value` is now `VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin`, in the drizzle table and in `MySql.migrationStatements` / `migrationSql`, so the lookup and the `(type, value)` unique key compare byte for byte. New exports: `MySql.binaryVarchar(name, { length })`, a `varchar` column under that collation for your own identifier columns; and `MySql.identifierCollation` (`"utf8mb4_bin"`). An application's own column the stores look identifiers up in, such as the single-table store's `users.email` or a `defineSchema` value column, needs the same collation on MySQL.
  
  **effect-auth (core).** Every service now reads identifiers through the new `lookupIdentifier(store, type, value)`, which treats a record whose `type` or `value` differs from the one asked for as a miss and logs a warning. This covers every store, bring-your-own ones included, and a store that compares loosely: a look-alike reads as an unknown address. `resolveUserByIdentifier`, `claimIdentifier` and `replaceIdentifier` use it too, as does the new `findIdentifierOwner(store, getUser, type, value, onDangling)`, which the sign-in-or-create flows (magic link, email and phone OTP, SSO, Google One Tap) now share. A password reset is bound to, stored with and sent to the resolved identifier's own value, and the email-verification resends go to the identifier's value. Behaviour change for a store that compares loosely: a sign-up of a look-alike value now fails on the store's unique index (`AuthError`) instead of reporting `IdentifierTakenError`. `identifierStoreConformance` (`/testing`) gains a case that checks values differing only by case, accent or width are distinct identifiers.
  
  Whether email input is restricted or punycoded is not decided here.
- a2624ea: Purge expired rate-limit rows (#686). `./sql`'s `purgeExpired` (and so the Alchemy packages' `purgeExpired`) now also deletes the `auth_rate_limits` rows whose window and block have both passed, in one `DELETE`, and `PurgeExpiredResult` gains `rateLimits`, the count it deleted. The drizzle package adds `RateLimitStore.purgeExpired(tables)`, one `DELETE` of the same rows from its rate-limit table. A row inside its window or still blocked stays.
- 93685f4: **Security hardening (#682), breaking:** `allowMissingClientIp: true` no longer starts a handler that would refuse every rate-limited request, and the magic link and the email-verification resend get the 60-second resend cooldown the OTPs have.
  
  - **`allowMissingClientIp: true` without a `trustedProxy` refuses to start.** Under `Http.make` a Web `Request` has no socket address, so with no `trustedProxy` no request has one, and every request the IP limit (`ipRateLimit`), an `IPRateLimitPlugin` or the dynamic client registration limit covers was answered `429`. `Http.make` now throws `ClientAddressConfigError`, and `Http.makeAsync` rejects with it, whenever one of those limits is on with no `trustedProxy`, whether or not `allowMissingClientIp` is set; the error's message says why when it is. Give the handler a `trustedProxy` (for example `ClientIP.cloudflare`), or pass `ipRateLimit: false`, still the only way to serve without the IP limit. With a `trustedProxy`, a request whose forwarded address is missing or unusable is refused with `429` on a limited endpoint as before.
  - **Magic link and email verification have a 60 s `resendCooldown` by default** (was off for the magic link, and absent for email verification), as the email and phone OTPs have since #590; `0` turns it off. `MagicLinkConfig.resendCooldown` defaults to `60_000`. `EmailVerificationConfig` gains `resendCooldown` (default `60_000`): `resendVerification` fails with `ResendTooSoonError`, sending nothing and keeping the outstanding link usable, when the user's newest token is younger than it. `POST /email-verifications` and the `AuthLifecycleService` sign-in and duplicate sign-up resends answer a resend inside the window as they answer any other, so it never tells an unverified account from an unknown address.
  - **`EmailVerificationStore` has a new method, `getLatestByUserId(userId)`**, the user's verification with the greatest `createdAt` or `null`, which the cooldown reads. The `./sql` store, `EmailVerificationStoreKV` and effect-auth-drizzle's token store implement it; a custom store must add it.
  - **The default IP limits stay**, and the README and `ipRateLimit`'s TSDoc now show how to override one endpoint: the first matching rule wins, so a rule ahead of `...Http.defaultEndpointRules` (for example a higher `POST /oauth2/token` limit for a confidential client's backend calling from one address) replaces that endpoint's default and keeps the rest.

### Patch Changes

- f49ee5d: Drop redundant default type arguments from the published declarations (`Redacted.Redacted<string>` is now written `Redacted.Redacted`, `Effect.Effect<A, E, never>` is `Effect.Effect<A, E>`, and so on); every type is unchanged (#503). Values that were stringified with `String(…)` are now converted explicitly: an OAuth profile id that is neither a string nor a number becomes `""` rather than `"[object Object]"`, the unsupported `id_token` algorithm error formats the header value (`"HS256"`), and a Twilio error body whose `code` or `message` is not a string is rendered as JSON.
- cc2bac6: Import Effect's helper modules (`Array`, `Option`, `Predicate`, `Record`, `Schema`, `String`) from their own entry points (`effect/Array`, …) rather than the `effect` barrel. The emitted `dist/` and `.d.ts` change their import specifiers only; no API or behaviour changes.
- b386606: `ownedListFilter`'s docs now say what it does not render yet: the new `group` visibility and the moderation axis of `Auth.OwnedAccess` (#637). A `group` row lists only for its owner, and the read scope's `groups` set is ignored.
- Updated dependencies [8d7fe03]
- Updated dependencies [c80f91c]
- Updated dependencies [fd32f3f]
- Updated dependencies [eafa773]
- Updated dependencies [701eebc]
- Updated dependencies [fe036f1]
- Updated dependencies [de98263]
- Updated dependencies [3829977]
- Updated dependencies [4037bcf]
- Updated dependencies [9598882]
- Updated dependencies [dd8715a]
- Updated dependencies [ea7f4ea]
- Updated dependencies [325f231]
- Updated dependencies [4649a7b]
- Updated dependencies [d66403e]
- Updated dependencies [f49ee5d]
- Updated dependencies [cf1e3c9]
- Updated dependencies [7a651a3]
- Updated dependencies [cc2bac6]
- Updated dependencies [1e7d8f4]
- Updated dependencies [8b65156]
- Updated dependencies [2096e2a]
- Updated dependencies [efba66d]
- Updated dependencies [7d9579e]
- Updated dependencies [4037bcf]
- Updated dependencies [e2ff7f7]
- Updated dependencies [6d33e11]
- Updated dependencies [b386606]
- Updated dependencies [32ebf2d]
- Updated dependencies [a2624ea]
- Updated dependencies [211f399]
- Updated dependencies [93685f4]
- Updated dependencies [f43b53d]
- Updated dependencies [7f3ab3d]
- Updated dependencies [68faced]
- Updated dependencies [b96f201]
- Updated dependencies [c50edb9]
- Updated dependencies [63e45ac]
- Updated dependencies [e57ea3c]
- Updated dependencies [e1770e3]
- Updated dependencies [88cd0a1]
  - @thomasfosterau/effect-auth@0.3.0

## 0.1.1

### Patch Changes

- 3c140a6: Ship `CHANGELOG.md` in the published tarball, so the release notes can be read from `node_modules` (#545).
- d39f978: Admit drizzle-orm's 1.0 line in the `drizzle-orm` peer range: `>=0.44.0 || >=1.0.0-rc.5` (was `>=0.44.0`, which rejects every 1.0 release candidate, since a range never matches a prerelease it does not name). The package's suite now runs on both lines, 0.45 and 1.0.0-rc.5 (#544).
  
  The README and API examples now hand drivers their client as `drizzle({ client })`: drizzle-orm 1.0 reads a bare client argument as a config and opens a default connection in its place.
- e52a95d: Pay down oxlint adoption allowances (#503): `AuthDatabase.delete` drops its unused type parameter, and the core's message catalog, header detection and client session refresh are rewritten without behaviour changes for valid inputs.
- Updated dependencies [55637b0]
- Updated dependencies [3c140a6]
- Updated dependencies [1cacf66]
- Updated dependencies [e52a95d]
- Updated dependencies [7f12561]
- Updated dependencies [47534bb]
- Updated dependencies [4c48eb4]
  - @thomasfosterau/effect-auth@0.2.0

## 0.1.0

### Minor Changes

- 9069e03: Bind the drizzle stores to Effect-shaped drivers, and let the application own the handle's
  lifetime (#181).
  
  - **Effect drivers.** `.execute()` returns a `Promise` on the classic drivers and an `Effect`
    on drizzle's Effect drivers (`drizzle-orm/effect-postgres`, `effect-pglite`,
    `effect-mysql2`, `effect-sqlite-*`, new in drizzle `1.0`). `DrizzleResult` is now the union
    of the two and the store layer adapts at runtime, so an Effect-shaped handle reaches the
    database with no Promise round trip anywhere between `Auth.SessionStore` and the driver.
    `effectDatabaseLayer` is the door for those handles; it checks the shape of the builder
    chain structurally, because drizzle's Effect entrypoints only exist from `1.0` and this
    package's peer range starts at `0.44`.
  - **Late-bound handles.** `databaseLayer` and `effectDatabaseLayer` now accept an
    `Effect` yielding a handle as well as a handle. The `Effect` is run once per query, in the
    calling fiber, so a connection held in a `Context.Reference` follows the request that set
    it — what a request-scoped pool needs on Cloudflare Workers, where a pool's sockets are
    pinned to the request that opened them. No `AsyncLocalStorage`: the request scope is the
    Effect context.
  
  Passing a plain handle pins it for the life of the layer. The `DrizzleDatabase` service shape
  is `{ database: Effect<AuthDatabase> }`, so code that builds the layer by hand provides
  `{ database: Effect.succeed(db) }`.
- 9ff7ded: Both drizzle identifier stores implement `IdentifierStore.replace`, on PostgreSQL, SQLite and MySQL. The default store reads the identifier it replaces, inserts the new one, then deletes the old one; it opens no transaction of its own, so on a handle inside the application's transaction the two writes commit together, and otherwise a failure between them leaves the user holding both, never neither. `SingleTableIdentifierStore` rewrites the row in one `UPDATE users SET email, email_verified[, email_verified_at] WHERE id = <user> AND email = <old>`, on nullable and `NOT NULL` columns alike, keeping the user's id and creation time as the identifier's; a stale call writes nothing and resolves to `null`. Core email change works on both stores (#381).
- d0ba9c5: Promote attributes to real columns (#182). The users entry of `defineSchema` takes
  `promoted: { role: "role", … }` — attribute name to a column that reads back as a string, number,
  boolean or `null` — and the user store (direct and batched reads) presents each promoted column in
  `user.attributes` under that name, so `attributes.role` readers see the application's real, typed,
  `CHECK`-constrained `users.role` column. The column is the sole authority for its key: a value under
  the same key in the `jsonb` bag is ignored, and a `NULL` column leaves the key absent. The users
  table's `attributes` mapping is now optional, so a table whose every attribute is a column — the
  shape the applications' `users` tables have — needs no bag at all.
- c10c03d: Let the stores run against tables this package did not define (#182).
  
  `Pg.defineTables()` could rename the three auth tables and nothing else, so an application
  adopting effect-auth **in place** — one whose entity graph already has foreign keys into
  `users.id`, and whose primary keys are `uuid` rather than `text` — had to migrate its whole
  graph to meet this package's schema. `defineSchema` inverts that: it pairs each table with a
  mapping from the fields the stores need to the columns _that_ table actually has, and the
  stores project through the mapping.
  
  ```ts
  const stores = layer(
    defineSchema({
      sessions: { table: appSessions, columns: { id: "digest", userId: "account", ... } },
      users: { table: appUsers, columns: { id: "key", name: "displayName", ... } },
      identifiers: { table: appHandles, columns: { id: "key", type: "kind", ... } },
    }),
  );
  ```
  
  The mapping is checked at the application's own call site: `ColumnKey` picks out exactly
  those keys of a table whose selected value is assignable to the type the store needs, so
  naming a `text` column for `expiresAt`, a non-nullable one for `verifiedAt`, or a column that
  does not exist, is a compile error rather than a runtime surprise. Column names are free;
  column types are free as long as they read back as the value the domain uses, which is what
  makes `uuid` keys a mapping rather than a migration.
  
  Every store factory — `SessionStore.layer`, `UserStore.layer`, `IdentifierStore.layer`,
  `Requests.layer` and the aggregate `layer` — now takes `Tables | AuthSchema`, so passing
  `Pg.tables`, `Sqlite.tables`, `MySql.tables` or a `defineTables(...)` result works exactly as
  before; the fixed-shape path builds the identity mapping and runs the same code. Writes still
  cover only the mapped columns, so an application column the stores know nothing about needs a
  database-level default. Promoting a named attribute to a real typed column the stores write,
  and the single-table `users.email` identifier mode, are the remaining parts of #182.
  
  The one behaviour change on the existing path: reads now project the columns the stores
  actually use instead of `SELECT`ing every column of the table, so `effect_auth_users.password_hash`
  is no longer fetched by `UserStore`. `AuthDatabase.select` gained a projecting overload for
  this, and `DrizzleSelectFrom`/`DrizzleSelectFiltered` are now aliases over row-shaped
  `DrizzleRowSelectFrom`/`DrizzleRowSelectFiltered` — same meaning, same type arguments.
- b6f7dd0: Initial release of `SingleTableIdentifierStore`, an opt-in `IdentifierStore` that keeps a user's email identifier on the application's own `users` row: the address in `email`, its verified flag in `email_verified`, and the row's `created_at` as the identifier's creation time. An application whose users table already holds the login address can use it without an identifiers table. It holds one identifier per user, an email. Any other identifier type, and a second address for the same user, are refused with an `AuthError`. Enter through `SingleTableIdentifierStore.layer(SingleTableIdentifierStore.defineUsers({ ... }))`. The default multi-identifier `IdentifierStore` is the one `layer()` provides and stays the default.
  
  `defineUsers` accepts a `NOT NULL` `email` column as well as a nullable one; the store reads which from the column. On a `NOT NULL` column a targeted delete of an address is refused with an `AuthError` and the address stays, and `deleteByUser` leaves the row for account deletion to remove. Email change works on both shapes: the store's `replace` rewrites the address in one `UPDATE` guarded on the old address, so a `NOT NULL` row is never left `NULL`. An optional `emailVerifiedAt` mapping stores and reports the verification time; without it, `verifiedAt` is not stored. The README gives the unique-index DDL per dialect.
- 51edf74: Built for Effect `4.1` (#501, #499).
  
  **Breaking peer ranges:** every package above now requires `effect ^4.1.0`, and the Alchemy packages require `alchemy` `2.0.0-beta.85` (effect-auth-alchemy-postgres also `@effect/sql-pg ^4.1.0`). Effect 4.1 removed the root `Crypto` module in favour of `effect/crypto`; alchemy beta.84 and earlier import that removed module, and beta.85 peers on `effect ^4.1.0` itself.
  
  **Breaking — randomness and digests come from `effect/crypto`.** Services that yielded `Crypto.Crypto` now yield `SecureRandom.SecureRandom`, and the ones that hash (OAuth PKCE, the OIDC provider, WebAuthn, `HaveIBeenPwnedPlugin`) also yield `Digest.Digest`. Every `static layer` still provides both through `PlatformCrypto.layer`, so only code that builds a service from its raw `make` changes: provide `SecureRandom.layerWebCrypto` and `Digest.layerWebCrypto` (or your own implementations) where it provided `Crypto.Crypto`. The OTP primitives that took a `Crypto` instance (`generateBase32Secret` and friends) take a `SecureRandom` service instead. `OAuthProvider.generateAuthorizationUrl`, `generatePKCE` and `SsoService.signIn` add `Digest.Digest` to their requirements.
  
  `layerMemoryKeyValueStore` implements `KeyValueStore.keys`, which Effect 4.1 added to the interface. effect-auth-alchemy-cloudflare's `D1Client` names its driver (`SqlClient.driver` is `"d1"`).
- 8d904a6: Built for Effect `4.0.0-rc.118`.
  
  Every package above requires `effect >=4.0.0-rc.118`. The published `dist/` imports rc.118's module paths (`effect/http-api`, `effect/http`, `effect/sql`, `effect/persistence`, `effect/process`, and so on), which earlier Effect releases don't have, so install `effect` and any `@effect/*` companion at rc.118 or later.
  
  - **An empty encryption secret is a configuration error.** The stock config providers read an empty environment variable as absent, which would silently turn encryption at rest off. So `JWT_ENCRYPT_PRIVATE_KEY_SECRET=""`, `OAUTH_ENCRYPT_TOKENS_SECRET=""` and `TWO_FACTOR_ENCRYPT_SECRET=""` fail `jwtServiceConfig`, `oauthServiceOptionsConfig` and `multiFactorConfig` at startup with a `ConfigError` naming the variable ("set but empty"). An **unset** variable means encryption is off. Unset or fix any such variable that your templating or secrets manager renders as `""`. Empty `JWT_ISSUER` and `TRUSTED_DEVICE_SECRET` fail as missing, and an empty `TRUSTED_DEVICE_MAX_AGE_MS` uses its default (#252).
- cc67083: Framework packages, form components, and adapter reworks.
  
  - The Svelte binding moved out of the client into its own package, `@thomasfosterau/effect-auth-svelte`, authored as Svelte 5 runes `.svelte` components, with six out-of-the-box headless form components: `SignInForm`, `SignUpForm`, `PasswordResetRequestForm`, `PasswordResetConfirmForm`, `MagicLinkForm`, `EmailOtpForm`. The client package no longer has `./react`, `./svelte`, `./vue`, or `./types` subpaths; wire types come from the core package's `Http` namespace, and the client's `emailOTP`/`phoneOTP` sections are now `emailOtp`/`phoneOtp`.
  - `@thomasfosterau/effect-auth-drizzle` supports PostgreSQL, SQLite, and MySQL through per-dialect table modules (`Pg`, `Sqlite`, `MySql`) over a structural database seam, and its store modules are namespaced with `make`/`layer` exports (`SessionStore.make`, `UserStore.layer`, `Requests.layer`, ...).
  - `@thomasfosterau/effect-auth-alchemy-cloudflare` was rebuilt: the bespoke D1 wrapper and hand-rolled stores are gone; a D1-backed `SqlClient` now drives the shared `@thomasfosterau/effect-auth/sql` stores, and the `AuthSchema` resource runs through the real Alchemy engine.
- fa438cf: `IdentifierStore.create` gains a typed refusal, `IdentifierRefusedError`, for an identifier a store cannot hold by its own shape: a store that keeps one email per user refuses a second, and an emails-only store refuses any other type. `claimIdentifier` passes it through. SCIM answers it with `409` and `scimType: "uniqueness"` instead of a `500`, so a `userName` change on a one-email store reaches the IdP as a request to reconcile. The other flows (sign-up, email change, username, phone number, admin extras) report it as an `AuthError`, as before, through the new `refusalAuthError` (#379).
  
  effect-auth-drizzle's `SingleTableIdentifierStore` raises `IdentifierRefusedError` where it raised `AuthError` for those two refusals; a user with no row is still an `AuthError`.
- 8e5fc41: Add owned-material read access and its drizzle rendering (#190).
  
  `Auth.OwnedAccess.make({ guards, viewPrivate })` interprets a three-state visibility axis
  (`public | followers | private`) plus an orthogonal `draft` flag, in two shapes built from the same
  facts: `canView(row)`, the per-row predicate (never fails — a `false` is a 404 to the caller,
  decided by the policy kernel over `OwnedAccess.policies`), and `readScope`, the per-request
  `all | public | member(userId, following)` scope a list renders as its `WHERE`. The `followers`
  state resolves through the `IsFollower` service (a row check plus the viewer's follow set) read with
  `Effect.serviceOption`, so a runtime that does not provide it fails closed; `isFollowerNever` makes
  that explicit.
  
  `@thomasfosterau/effect-auth-drizzle` adds `ownedListFilter(columns)(scope)`, which renders the scope
  over any table's or view's owner / visibility / draft columns — the follow set nested as an
  `owner IN (SELECT …)` subquery, never a materialised list — and `isFollowerLayer`, the follower seam
  over an application's own follow table. A property test runs the rendered filter and `canView` over
  one corpus in PGlite and requires them to agree on every row.
- 213497b: `UserStore` holds no credentials: its contract is `get` alone. Sign-in reads and
  writes the password hash through
  `Auth.Email.EmailPasswordStore.getPasswordHash`/`setPasswordHash`, which
  `@thomasfosterau/effect-auth/sql` and `@thomasfosterau/effect-auth-drizzle`
  implement. In `@thomasfosterau/effect-auth-drizzle`, `Requests.getUser` /
  `UserStore.GetUser` batch user reads.
- 311e9cb: Make the `role` attribute safe to authorize on (#193, the parts that pair with the ladder).
  
  - **Server-only attributes.** `UserService.updateUserAttributes` now refuses — with
    `InvalidInputError`, writing nothing — any key in `UserServiceConfig.serverOnlyAttributes`, which
    defaults to `["role"]`: a profile-update path built on it can no longer let a user set their own
    rung. **Behaviour change:** code that set `role` through `updateUserAttributes` must move to
    `AdminService.setRole` (or pass `UserService.layer({ serverOnlyAttributes: [] })` to opt out).
  - **Constrained values.** `AdminConfig.roles` (an app's `Ladder` satisfies it) makes `setRole` and
    `createUser` refuse a role off the ladder with `AdminError`, whichever door the role comes in by.
  - **Declared once.** `LadderSchema.rung(ladder)` is the ladder's rungs as a `Schema`, and
    `@thomasfosterau/effect-auth-drizzle`'s `ladderCheck(column, ladder)` is the matching `CHECK`
    expression (rungs inlined as quoted literals), so the type, the runtime check and the database
    backstop come from one declaration.

### Patch Changes

- b9a8437: With `antiEnumeration: true`, email and password sign-up answers an address found taken at the insert (a lost race, or a store whose `createUser` reports `created: false`) exactly as it answers one the pre-check finds taken: it hashes the submitted password and returns the same no-session result, so neither the response nor its timing tells an existing account apart (#410).
  
  `CreateUserResult` and every `createUser` seam's docs state that a writer leaves an existing user's row unmodified: a plain `INSERT` that lets the unique index fail, or `ON CONFLICT DO NOTHING` followed by a select, and never `ON CONFLICT DO UPDATE`. effect-auth-drizzle's `SingleTableIdentifierStore` docs and README say the same for `onConflictDoNothing` and `onConflictDoUpdate`, and the README's writers return the user's `name`.
- 61847b0: Every exported symbol has a doc-comment summary that shows in editor hovers: the core's service classes (with the stores each one requires), configs and results, the `Condition` and `Policy` scope constructors, the `Observability` record helpers, the HTTP list views and error schemas, the SQL stores and their layers, drizzle's row types and every `databaseLayer` overload, and `AuthClientOptions`. `hashToken` carries its own doc comment, and the client module overview opens with its summary rather than a tag line.
  
  Doc comments on `SessionResolution.resolveFailOpen` and `resolveAtEdgeFailOpen` (`http/RemoteSession.ts`) point at `docs/ARCHITECTURE.md` for the fail-open precondition.
- 416fc73: `SingleTableIdentifierStore`'s module docs and the README describe core sign-up on a `NOT NULL` `email` column: core passes the address to the application's `createUser` as `input.identifier`, the application's writer inserts the row holding it and reports `created: true`, and the claim that follows finds the address on the row and writes nothing more. On a nullable column the writer may also leave the address out, and the claim writes it. The README gives a writer for each column shape, both compiled and run in the package's tests (#380, #406).
- f79057f: Pin that the stores join an application's own drizzle Effect transaction (#181): inside
  `db.transaction(tx => …)` on `drizzle-orm/effect-postgres`, every store query — direct and batched
  through `Requests` — resolves its handle and runs on the transaction's own fiber, so it sees the
  transaction's uncommitted writes and commits or rolls back with it, with no service capture of the
  kind the applications' Better Auth adapter needed. Documented in the README.
- 89802ec: Built and tested against Effect `4.0.0`. The `effect` peer floor is unchanged (`>=4.0.0-rc.118`), so consumers still on `4.0.0-rc.118` keep working; `@effect/*` companions such as `@effect/sql-pg` should match whichever `effect` you install.
- dcffe28: Internal refactor for the Effect lint presets, with these observable edges:
  
  - `SessionService.createSession` / `setSessionAttributes`, `UserService.updateUserAttributes`, the `Username` sign-up and sign-in inputs and `ScimUserStore.create` take `Types.Attributes` (the readonly form of `Record<string, unknown>`); existing callers still type-check.
  - OAuth userinfo, OIDC discovery, JWKS and id_token segments that are not JSON objects now fail with `OAuthProviderError`, and a malformed JWKS document fails with `JwtError("Failed to fetch JWKS")`, instead of a defect or a confusing later error.
  - A CAPTCHA verification body of `null` now counts as a failed verification (`CaptchaError`) instead of a defect.
  - The sql stores decode their JSON columns with Schema, so a malformed stored value fails with the same `AuthError` instead of passing through unchecked; `readRbacPolicies` (drizzle) may return policies in a different order (decisions are unchanged).
  - Several thrown plain `Error`s (invalid header names, reserved principal types, malformed permissions, OTP URI and COSE key errors, session-cache config) are now tagged error classes with the same message; they are still `Error` instances.
  - resend and twilio wrap a failed non-2xx body read in a private tagged defect; saml reads non-object attribute bags as empty.
  - Effect handlers that became `Effect.fn` (auth middleware schemes, `requireScim`, JWT key rotation, decoy hashing) now emit a tracing span.
- 0def0c5: The `effect` peer range is now `^4.1.0` (was `>=4.1.0`), and effect-auth-alchemy-postgres's `@effect/sql-pg` peer is `^4.1.0` too. The floor is unchanged: the packages need `effect/crypto`, which first shipped in Effect 4.1. The caret form stops the range from claiming a future Effect 5 it was never tested against.
- 02df078: Publish from the library tooling standard (#222). Every package now takes its dependency versions
  from the workspace's strict pnpm catalog and its published peer ranges from `catalog:peers`, so the
  ranges consumers see are declared once; the published ranges themselves are unchanged. Releases are
  published by `pnpm publish` through npm OIDC trusted publishing (provenance is left to npm, never forced). The packages' `build` / `test` / `typecheck` scripts moved into Vite+ tasks
  (`build`, `test:unit`, `check`), so the published manifests no longer carry them.
- Updated dependencies [84c9180]
- Updated dependencies [8ebcb4a]
- Updated dependencies [a1b01ae]
- Updated dependencies [b9a8437]
- Updated dependencies [68709bf]
- Updated dependencies [b2e7fd4]
- Updated dependencies [bbb24fe]
- Updated dependencies [106bb64]
- Updated dependencies [95f9ba6]
- Updated dependencies [ca3abfb]
- Updated dependencies [7f5206e]
- Updated dependencies [29d011c]
- Updated dependencies [afd57ae]
- Updated dependencies [20cde53]
- Updated dependencies [c1b0737]
- Updated dependencies [416fc73]
- Updated dependencies [2d26680]
- Updated dependencies [aa7b6e6]
- Updated dependencies [048e031]
- Updated dependencies [69b1d18]
- Updated dependencies [6d6bf02]
- Updated dependencies [61847b0]
- Updated dependencies [89802ec]
- Updated dependencies [51edf74]
- Updated dependencies [dcffe28]
- Updated dependencies [0def0c5]
- Updated dependencies [8d904a6]
- Updated dependencies [03bdfea]
- Updated dependencies [42d0f03]
- Updated dependencies [b165354]
- Updated dependencies [cc67083]
- Updated dependencies [fa438cf]
- Updated dependencies [5ab2078]
- Updated dependencies [9ff7ded]
- Updated dependencies [78dac5f]
- Updated dependencies [78dac5f]
- Updated dependencies [41ce19d]
- Updated dependencies [b1fbf57]
- Updated dependencies [ce56aeb]
- Updated dependencies [e03530e]
- Updated dependencies [4c70cd2]
- Updated dependencies [c1ba5f6]
- Updated dependencies [02df078]
- Updated dependencies [4e6293b]
- Updated dependencies [2484af6]
- Updated dependencies [6bee50c]
- Updated dependencies [90d7a79]
- Updated dependencies [d767491]
- Updated dependencies [7f5206e]
- Updated dependencies [e6c3a64]
- Updated dependencies [39654ad]
- Updated dependencies [f4f6606]
- Updated dependencies [624a9b5]
- Updated dependencies [373bb87]
- Updated dependencies [ec17f5d]
- Updated dependencies [8e5fc41]
- Updated dependencies [504ae0d]
- Updated dependencies [c99689b]
- Updated dependencies [1d47091]
- Updated dependencies [3de5d6a]
- Updated dependencies [a108a36]
- Updated dependencies [624f356]
- Updated dependencies [ef58828]
- Updated dependencies [00aa6e9]
- Updated dependencies [8213f5b]
- Updated dependencies [d2d8163]
- Updated dependencies [856d6fe]
- Updated dependencies [8235dad]
- Updated dependencies [5a48055]
- Updated dependencies [89749b6]
- Updated dependencies [213497b]
- Updated dependencies [5ab875a]
- Updated dependencies [f5bf843]
- Updated dependencies [8fce539]
- Updated dependencies [a517a32]
- Updated dependencies [5e1d6ce]
- Updated dependencies [311e9cb]
- Updated dependencies [a81a752]
- Updated dependencies [50a4084]
- Updated dependencies [36788a7]
- Updated dependencies [68e339a]
- Updated dependencies [2ba63b6]
- Updated dependencies [408285d]
- Updated dependencies [a3131b6]
- Updated dependencies [f87095c]
- Updated dependencies [2510ce4]
- Updated dependencies [45e863a]
- Updated dependencies [fed9d0c]
- Updated dependencies [03a3219]
- Updated dependencies [ca3abfb]
- Updated dependencies [9ff7ded]
- Updated dependencies [cbeda0d]
- Updated dependencies [8f78034]
- Updated dependencies [f7bafc0]
- Updated dependencies [c092987]
- Updated dependencies [ef0207d]
- Updated dependencies [bfa558e]
- Updated dependencies [3875062]
- Updated dependencies [1031ed5]
- Updated dependencies [5ab2078]
- Updated dependencies [9b1fe6f]
  - @thomasfosterau/effect-auth@0.1.0
