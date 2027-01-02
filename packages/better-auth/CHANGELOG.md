# @thomasfosterau/effect-auth-better-auth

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

- ebfff6b: `BetterAuthCredentials` now sends sign-up, sign-in and sign-out through BetterAuth's own router (`auth.handler`) instead of `auth.api.*`, so BetterAuth's rate limiter, origin check and trusted origins apply to them. It needs BetterAuth's `baseURL` set; without it each call fails with `AuthError`. Pass the browser's request headers unchanged.
  
  `usersLayer`'s `updateUserAttributes` now refuses every user column BetterAuth declares `input: false` (the admin plugin's ban columns, `twoFactorEnabled`, `additionalFields` declared so) and other known plugin authority columns, with `InvalidInputError`, as BetterAuth's own routes refuse them to a client.
- 3e52af5: Passkeys can now be post-quantum. `WebAuthnService` offers ML-DSA-65, ML-DSA-44 and ML-DSA-87 (RFC 9964; COSE -49, -48, -50) ahead of ES256, RS256 and EdDSA wherever the runtime can verify them (Node 24.7 or later, or Cloudflare Workers with the `webcrypto_modern_algorithms` flag), and verifies them at sign-in; `postQuantum: false` turns this off. A registration may now use only an algorithm the service offered. `Cipher` gains `mlDsaPublicKeyToSpkiDer` and `supportsMlDsa`, and `SpkiAlgorithm` the ML-DSA names. The `effect` peer of every package is now `^4.2.0`, the first release with ML-DSA in `effect/crypto`.

### Patch Changes

- e8a6569: Users, sessions and identifiers now hold their instants as `DateTime.Utc` rather than `Date`, read from `Clock` through `DateTime.now`. This finishes moving every record instant in the core to `DateTime.Utc`.
  
  Breaking: these fields and arguments change type from `Date` to `DateTime.Utc`.
  
  - `Types.User.createdAt` / `updatedAt`; `Types.Session.expiresAt` / `createdAt` / `lastActivityAt`; `Identifier.verifiedAt` / `createdAt`, the `verifiedAt` that `IdentifierStore.setVerified` takes, and `NewUserIdentifier.verifiedAt`.
  - `UserProfileUpdate.updatedAt`, `UserAttributesUpdate.updatedAt`, `SessionTouch.lastActivityAt` / `expiresAt` and `SessionLimit.now`.
  - `AccountActivityStore`'s `recordSignIn` instant, `lastSignIn` result, `IdleAccountQuery.before` and `IdleAccount.lastSignInAt`.
  - `TemplateLink.createdAt` and `makeLink`'s `now`, `ClientCertificateIdentity.notAfter`, `CloudflareAccessIdentity.issuedAt` / `expiresAt`, the impersonation hooks' `expiresAt`, `Testing.fixtureEpoch`, `Testing.sessionFor`'s `now` and `RunAs`'s `toUser` `now`.
  
  A store implemented outside these packages converts at its boundary (`DateTime.makeUnsafe(ms)` or `DateTime.fromDateUnsafe(date)` in, `DateTime.toEpochMillis` or `DateTime.toDateUtc` out). Stored data and wire formats are unchanged: `./sql`, the key-value stores and the drizzle stores keep their columns, and the `users`, `sessions`, `identifiers` and `second-factor-challenges` resources keep epoch milliseconds, now decoded to `DateTime.Utc` (`RemoteSession` included).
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

## 0.1.2

### Patch Changes

- Updated dependencies [57fa0fd]
- Updated dependencies [36735ea]
  - @thomasfosterau/effect-auth@0.12.0

## 0.1.1

### Patch Changes

- Updated dependencies [28615db]
- Updated dependencies [76a2188]
  - @thomasfosterau/effect-auth@0.11.0

## 0.1.0

### Minor Changes

- d5e97bf: New package: BetterAuth as the backend for effect-auth's services. `BetterAuthSessions.lookup` resolves a request's session through `auth.api.getSession` and relays BetterAuth's `Set-Cookie` lines (for the SvelteKit `handle`); `sessionServiceLayer`, `usersLayer` and a read-only `IdentifierStore` implement the core's contracts over BetterAuth's internal adapter; `BetterAuthCredentials` wraps sign-up, sign-in and sign-out; `betterAuthHasher` verifies BetterAuth's scrypt hashes.

### Patch Changes

- Updated dependencies [4ce6b39]
  - @thomasfosterau/effect-auth@0.10.0
