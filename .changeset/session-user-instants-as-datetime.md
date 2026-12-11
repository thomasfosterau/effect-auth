---
"@thomasfosterau/effect-auth": minor
"@thomasfosterau/effect-auth-drizzle": patch
"@thomasfosterau/effect-auth-better-auth": patch
---

Users, sessions and identifiers now hold their instants as `DateTime.Utc` rather than `Date`, read from `Clock` through `DateTime.now`. This finishes moving every record instant in the core to `DateTime.Utc`.

Breaking: these fields and arguments change type from `Date` to `DateTime.Utc`.

- `Types.User.createdAt` / `updatedAt`; `Types.Session.expiresAt` / `createdAt` / `lastActivityAt`; `Identifier.verifiedAt` / `createdAt`, the `verifiedAt` that `IdentifierStore.setVerified` takes, and `NewUserIdentifier.verifiedAt`.
- `UserProfileUpdate.updatedAt`, `UserAttributesUpdate.updatedAt`, `SessionTouch.lastActivityAt` / `expiresAt` and `SessionLimit.now`.
- `AccountActivityStore`'s `recordSignIn` instant, `lastSignIn` result, `IdleAccountQuery.before` and `IdleAccount.lastSignInAt`.
- `TemplateLink.createdAt` and `makeLink`'s `now`, `ClientCertificateIdentity.notAfter`, `CloudflareAccessIdentity.issuedAt` / `expiresAt`, the impersonation hooks' `expiresAt`, `Testing.fixtureEpoch`, `Testing.sessionFor`'s `now` and `RunAs`'s `toUser` `now`.

A store implemented outside these packages converts at its boundary (`DateTime.makeUnsafe(ms)` or `DateTime.fromDateUnsafe(date)` in, `DateTime.toEpochMillis` or `DateTime.toDateUtc` out). Stored data and wire formats are unchanged: `./sql`, the key-value stores and the drizzle stores keep their columns, and the `users`, `sessions`, `identifiers` and `second-factor-challenges` resources keep epoch milliseconds, now decoded to `DateTime.Utc` (`RemoteSession` included).
