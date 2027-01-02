# @thomasfosterau/effect-auth-alchemy-cloudflare

## 0.23.0

### Minor Changes

- e38bdb3: Peer on `alchemy` 2.0.0-beta.88 (and `@alchemy.run/cloudflare` 2.0.0-beta.88 for the Cloudflare adapter). Breaking: upgrade them together, and read alchemy's own beta.88 release notes, which list breaking changes. alchemy beta.88 requires `effect` `~4.2.0`.

### Patch Changes

- Updated dependencies [54d715f]
- Updated dependencies [b06f362]
- Updated dependencies [5ad9dd3]
  - @thomasfosterau/effect-auth@0.23.0
  - @thomasfosterau/effect-auth-orm@0.23.0

## 0.22.0

### Patch Changes

- Updated dependencies [12516b4]
- Updated dependencies [8ef5056]
  - @thomasfosterau/effect-auth@0.22.0
  - @thomasfosterau/effect-auth-orm@0.22.0

## 0.21.3

### Patch Changes

- Updated dependencies [9f4470f]
  - @thomasfosterau/effect-auth@0.21.3
  - @thomasfosterau/effect-auth-orm@0.21.3

## 0.21.2

### Patch Changes

- 933ea63: Accept `@thomasfosterau/effect-orm`, `-orm-pg` and `-orm-sqlite` 0.8 and 0.9 as peers. effect-auth-orm's `AnyDatabase` now type checks against effect-orm 0.8, which narrowed what a database may hold.
- e357cc2: Spell out the one-letter parameter names in the declarations and doc comments, so an editor shows what each argument is. Behaviour is unchanged.
- Updated dependencies [933ea63]
- Updated dependencies [8ae1a50]
- Updated dependencies [e357cc2]
  - @thomasfosterau/effect-auth-orm@0.21.2
  - @thomasfosterau/effect-auth@0.21.2

## 0.21.1

### Patch Changes

- @thomasfosterau/effect-auth@0.21.1
  - @thomasfosterau/effect-auth-orm@0.21.1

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
  - @thomasfosterau/effect-auth-orm@0.21.0

## 0.20.0

### Minor Changes

- 186c9d2: The stores and schema now come from effect-auth-orm's `auth_*` preset instead of the core's deprecated `/sql`. The first deploy of `AuthSchema` moves tables an earlier release created, keeping their rows, and from then on effect-orm's migrator applies changes and records them in `_effect_orm_schema`.
  
  Breaking: `AuthSchema`'s `statements` attribute is now `migrations` (the number of recorded migrations); the D1 Action's input carries the preset's effect-orm snapshot (`schema`) instead of the DDL; `@thomasfosterau/effect-orm` and `-pg` (and `-sqlite` for D1) are new peers, and the `effect` peer floor rises to `^4.2.1`, effect-orm's. alchemy-postgres adds `layerOver(client)`, the stores over a `SqlClient` layer you already have, and `purgeExpired` takes the preset's purge options.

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
- Updated dependencies [186c9d2]
- Updated dependencies [1fb2e2c]
- Updated dependencies [72d1a33]
- Updated dependencies [deb55fc]
- Updated dependencies [deb55fc]
- Updated dependencies [3e114a8]
- Updated dependencies [b15c341]
- Updated dependencies [13918e1]
  - @thomasfosterau/effect-auth@0.20.0
  - @thomasfosterau/effect-auth-orm@0.20.0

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

- 3e52af5: Passkeys can now be post-quantum. `WebAuthnService` offers ML-DSA-65, ML-DSA-44 and ML-DSA-87 (RFC 9964; COSE -49, -48, -50) ahead of ES256, RS256 and EdDSA wherever the runtime can verify them (Node 24.7 or later, or Cloudflare Workers with the `webcrypto_modern_algorithms` flag), and verifies them at sign-in; `postQuantum: false` turns this off. A registration may now use only an algorithm the service offered. `Cipher` gains `mlDsaPublicKeyToSpkiDer` and `supportsMlDsa`, and `SpkiAlgorithm` the ML-DSA names. The `effect` peer of every package is now `^4.2.0`, the first release with ML-DSA in `effect/crypto`.

### Patch Changes

- 2d47a9b: Cap a user's concurrent sessions with `SessionConfig.maxSessionsPerUser` (`{ max, policy, machine, impersonation }`). Past the cap, `SessionService.createSession` evicts the user's oldest live sessions (`policy: "evictOldest"`, the default) and fires the new `afterSessionEvicted` hook for each, which `AuditPlugin` logs as `session_expired`, or refuses the sign-in with `SessionLimitError` (`SESSION_LIMIT_REACHED`, `403` over HTTP) under `policy: "refuse"`. Interactive, machine and impersonation sessions are separate pools; machine and impersonation sessions are exempt unless set to `"capped"`. The cap needs a store with the new optional `SessionStore.createWithinLimit`, which decides and writes in one atomic step: the memory store and `./sql` implement it (in a transaction holding the user's row), and the layer dies with `SessionConfigError` on a store without it or a `max` that is not a positive integer. `SessionStore.planSessionLimit` is the decision as a pure function, and `sessionStoreConformance` checks the new method when a store has it.
  
  On D1, `effect-auth-alchemy-cloudflare`'s `Storage.layer` offers its `SessionStore` without `createWithinLimit`, since a D1 batch cannot read and write atomically, so the cap is refused at build there.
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

## 0.5.3

### Patch Changes

- Updated dependencies [57fa0fd]
- Updated dependencies [36735ea]
  - @thomasfosterau/effect-auth@0.12.0

## 0.5.2

### Patch Changes

- Updated dependencies [28615db]
- Updated dependencies [76a2188]
  - @thomasfosterau/effect-auth@0.11.0

## 0.5.1

### Patch Changes

- Updated dependencies [4ce6b39]
  - @thomasfosterau/effect-auth@0.10.0

## 0.5.0

### Minor Changes

- aa4e451: **Breaking:** every package follows Effect's export layout. The root barrel re-exports each public module as a PascalCase namespace and nothing flat, and each module is also its own PascalCase subpath.
  
  - `@thomasfosterau/effect-auth`: `Auth.SessionService` becomes `Auth.SessionService.SessionService`, `Auth.User` (the record) becomes `Auth.Types.User`, and `Auth.AuthError` becomes `Auth.Errors.AuthError`. A named import moves to its module's subpath: `import { SessionService } from "@thomasfosterau/effect-auth/SessionService"`.
  - The cluster subpaths are PascalCase: `./Email`, `./OAuth`, `./Password`, `./Plugins`, `./MultiFactor` and `./Ladder` replace `./email`, `./oauth`, `./password`, `./plugins`, `./multifactor` and `./ladder`. The subpaths that gate an optional peer or a runtime stay as they are: `./http`, `./client`, `./client/atoms`, `./client/testing`, `./sql`, `./saml`, `./scrypt` and `./testing`.
  - `utils` is now the `Normalize` module (`Auth.Normalize.normalizeEmail`).
  - Each adapter's root exports one namespace per module, for example `Drizzle.Layers.layer`, `Drizzle.Database.databaseLayer`, `SvelteKit.Handle.handle`, `Argon2.Argon2.argon2Hasher`, `AuthD1.Storage.layer` and `Postgres.Postgres.layer`. Each module is also a subpath (`@thomasfosterau/effect-auth-drizzle/Layers`).
- f0e7e63: **Breaking:** options objects spell an optional member `readonly x?: T`, without `| undefined`, as in the core. Under `exactOptionalPropertyTypes`, a caller holding a value that may be `undefined` leaves the key out instead of passing `x: undefined`. This covers the SvelteKit `handle` and credential-action options, the Drizzle column maps and store options, the Argon2 cost options and the D1 client's `spanAttributes`.

### Patch Changes

- e9c5876: Import every Effect module from its own entry point (`effect/Effect`, `effect/Layer`, …) rather than the `effect` barrel. The emitted `dist/` and `.d.ts` change their import specifiers only; no API or behaviour changes.
- 8c6a234: `purgeExpired` (`./sql`, and the Alchemy packages' `purgeExpired` through it) now deletes every expiring row, not only magic links, email OTPs and rate limits: expired sessions, OAuth states, WebAuthn challenges, pending second factors, email verifications and password resets, ended or idle account-lockout counters, and email-OTP failure budgets 25 hours after their latest wrong code. `PurgeExpiredResult` reports each table, and `purgeExpiredWith` takes `accountLockoutRetention` and `otpFailureRetention`. `migrate` adds the expiry indexes and an `auth_account_lockout_attempts` table, which `registerAttempt` now writes.
  
  `purgeExpiredKV` covers every `*StoreKV` prefix the same way (`purgeExpiredKVWith` takes `otpFailureRetention`), and removes a purged token from its user's index. Expiring KV records are written in an expiry envelope, and `RateLimitStoreKV.set` keeps an entry for the TTL it is given. Records written before this read as before.
  
  `memoryAccountLockoutStore`, `memorySamlReplayStore` and `AnonymousService`'s record of completed links now drop their spent entries as they grow, so none grows without bound.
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

## 0.4.0

### Minor Changes

- f3e1da7: Add an Argon2id password hasher to the core over `effect/crypto`'s `Password` service: `Password.argon2idHasherLayer(options?)` (a `Layer<PasswordHasher, never, Kdf>`) and `Password.argon2idHasher(passwords, options?)`, with `argon2DefaultProfile`, `argon2ServerProfile` and `argon2DefaultVerifyLimits`. Provide `NodeCrypto.layerKdf` from `@effect/platform-node` or `@effect/platform-bun` (Node.js 24.7+ or Bun 1.4+). Hashes are the same `$argon2id$v=19$…` PHC strings effect-auth-argon2 writes, so stored hashes verify unchanged; a stored hash over the verify ceiling is refused before the KDF runs.
  
  **Breaking:** the core's `effect` peer is now `^4.1.5`, the release that added `effect/crypto`'s `Password` module. effect-auth-alchemy-cloudflare and effect-auth-alchemy-postgres raise their `effect` peer to `^4.1.5` with it.
  
  effect-auth-argon2 stays the Argon2id for Cloudflare Workers and other runtimes whose `Kdf` has no Argon2id; its docs now say so.

### Patch Changes

- Updated dependencies [f3e1da7]
- Updated dependencies [7635b1e]
- Updated dependencies [3fa7b9a]
- Updated dependencies [7d4de4b]
  - @thomasfosterau/effect-auth@0.8.0

## 0.3.0

### Minor Changes

- 23aa013: Peer on `alchemy` 2.0.0-beta.87 (and `@alchemy.run/cloudflare` 2.0.0-beta.87 for the Cloudflare adapter), and raise the `effect` peer floor to `^4.1.4`, which alchemy beta.87 requires. Breaking: upgrade `alchemy`, `@alchemy.run/cloudflare` and `effect` together.

### Patch Changes

- Updated dependencies [db2a726]
- Updated dependencies [93a9153]
  - @thomasfosterau/effect-auth@0.7.0

## 0.2.0

### Minor Changes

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

## 0.1.4

### Patch Changes

- Updated dependencies [efad4fb]
- Updated dependencies [c0f9b73]
- Updated dependencies [ca639d5]
- Updated dependencies [1f75f76]
- Updated dependencies [6f37516]
- Updated dependencies [05f7c10]
- Updated dependencies [90e1793]
  - @thomasfosterau/effect-auth@0.5.0

## 0.1.3

### Patch Changes

- Updated dependencies [2a2252c]
- Updated dependencies [6b7ffa8]
  - @thomasfosterau/effect-auth@0.4.0

## 0.1.2

### Patch Changes

- 9b63f86: **Security hardening (#631):** every adapter now depends on `@thomasfosterau/effect-auth` through a caret range (`^0.x.y`) instead of an exact pin. A consumer who upgrades the core within a minor (say, for a security patch) gets one copy of it, and no adapter keeps running a nested, unpatched core of its own. Under 0.x a caret range covers one minor, so the adapters are released with every core minor.
  
  **effect-auth-drizzle (#635):** the `drizzle-orm` peer range is bounded to the tested lines, `>=0.44.0 <0.46.0 || >=1.0.0-rc.5 <2`, and a new drizzle minor joins it once CI has run against it. The unused optional `@types/pg` peer is dropped.
- cc2bac6: Import Effect's helper modules (`Array`, `Option`, `Predicate`, `Record`, `Schema`, `String`) from their own entry points (`effect/Array`, …) rather than the `effect` barrel. The emitted `dist/` and `.d.ts` change their import specifiers only; no API or behaviour changes.
- 6d33e11: Security fix (#590): email and phone OTP sign-in could be brute-forced, because each resend issued a fresh code with a fresh attempt counter, so `maxAttempts` bounded one code and nothing bounded an address. Every wrong code is now also counted against the (address, purpose) pair in a failure budget that a resend, an expiry or the attempt limit never resets, and `send` backs off once it grows: after `backoff.freeFailures` wrong codes (default 5), `send` fails with `ResendTooSoonError` until `backoff.baseDelay` (default one minute), doubled for each further wrong code and capped at `backoff.maxDelay` (default one day), has passed since the latest one. A successful verification resets the count. There is no lockout: once the delay has passed a send goes through, so an attacker can slow an address's owner down but not lock them out. Under the defaults an attacker gets 18 guesses at an address in the first day and 3 a day after that, where before there was no limit. The backoff applies alike to an address with and without an account. `resendCooldown` now defaults to 60 seconds for `EmailOtpConfig` and `PhoneOtpConfig` (was off; `0` turns it off). Codes stay 6 digits.
  
  Breaking: `EmailOtpStore` and `PhoneOtpStore` gain `getFailures`, `recordFailure(address, purpose, at)` and `clearFailures`, over the new `OtpFailures` type (`{ count, lastFailureAt }`; the three methods are `OtpFailureBudget<Purpose>`), with `OtpBackoffConfig` for the new `backoff` option. A store keeps the budget apart from the code's record, so `upsert`, `delete` and `purgeExpired` leave it, and should make `recordFailure` one atomic statement. `EmailOtpStoreKV` keeps it under `email-otp-failures:<purpose>:<email>`, and `./sql` in the new `auth_email_otp_failures` table, which `migrate` (and so effect-auth-alchemy-cloudflare's `AuthSchema` on the next deploy) creates. `./testing` adds `emailOtpStoreConformance` and `phoneOtpStoreConformance`, `memoryPhoneOtpStore` and `memoryOtpFailures` (the budget's three methods, to spread into a store of your own). Migration: implement the three methods on a custom store and run the new conformance suite against it; run `migrate` once on a SQL database; a caller that sent twice in a row on purpose passes `resendCooldown: 0`.
- a2624ea: Purge expired rate-limit rows (#686). `./sql`'s `purgeExpired` (and so the Alchemy packages' `purgeExpired`) now also deletes the `auth_rate_limits` rows whose window and block have both passed, in one `DELETE`, and `PurgeExpiredResult` gains `rateLimits`, the count it deleted. The drizzle package adds `RateLimitStore.purgeExpired(tables)`, one `DELETE` of the same rows from its rate-limit table. A row inside its window or still blocked stays.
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

- fdbe133: Rebuild `@thomasfosterau/effect-auth-alchemy-cloudflare` on `@alchemy.run/cloudflare`'s D1 services (ADR-0023). `D1Client`, `layer`, `migrate` and `purgeExpired` take the `QueryDatabaseClient` that `Cloudflare.D1.QueryDatabase(database)` binds, and need the event's `RuntimeContext`; the structural `D1Database`, `D1PreparedStatement` and `D1Result` types are removed. A transaction is sent to D1 as `batch()`es, so the stores' multi-step writes between two reads now commit atomically. `AuthSchema(id, database)` is now an Alchemy Action over a `Cloudflare.D1.Database` (provide `Cloudflare.D1.QueryDatabaseLocal` on deploy); `AuthSchemaProvider`, `AuthSchemaProps`, `AuthSchemaProviderOptions`, `AuthSchemaDatabase`, `DEFAULT_DATABASE`, `UnknownDatabaseError` and `dropOnDelete` are removed. `@thomasfosterau/effect-auth-alchemy-postgres`'s `AuthSchema` doc comment now describes the D1 counterpart as an Action.
- ef36449: First release of `@thomasfosterau/effect-auth-alchemy-cloudflare` on Effect 4, built and tested against `effect` `4.0.0` and `alchemy` `2.0.0-beta.80` (#250).
  
  **Breaking peer ranges:** the package now requires `alchemy >=2.0.0-beta.80` and `effect >=4.0.0`. alchemy beta.79 and earlier import `effect/unstable/*`, which Effect removed in rc.118, so they can't load beside any `effect` this package supports; beta.80 is the first alchemy release that imports only `effect/*` paths, and it peers on `effect ^4.0.0` itself. So this package's `effect` floor is `4.0.0`, above the `>=4.0.0-rc.118` floor the other effect-auth packages keep. The packed `dist/` is smoke-tested on `4.0.0`.
  
  **Breaking — the D1 binding moves from `AuthSchema` props to `AuthSchemaProvider`.** Alchemy persists resource props as plain data and replays them on destroy, so a live binding passed as a prop was already gone by the time `delete` ran, and `dropOnDelete: true` would fail on any real `alchemy destroy`, not just under test. Mount the provider with the binding instead (`AuthSchemaProvider({ database: db })`, or `AuthSchemaProvider({ databases: { primary, tenants } })` for several) and declare the resource with plain data only: `AuthSchema("auth-schema", { dropOnDelete: true })`, using `database: "tenants"` to select a named binding. The provider must stay registered with its binding for destroys as well as deploys; a resource naming a database the provider doesn't hold now fails with the new `UnknownDatabaseError` rather than silently skipping the drop. New exports: `AuthSchemaProviderOptions`, `UnknownDatabaseError`, `DEFAULT_DATABASE`. Because the provider layer is built in `Alchemy.Stack`'s `providers` field, the D1 handle must be obtainable outside the program body, the same shape as alchemy's own providers taking credentials at registration.
- 51edf74: Built for Effect `4.1` (#501, #499).
  
  **Breaking peer ranges:** every package above now requires `effect ^4.1.0`, and the Alchemy packages require `alchemy` `2.0.0-beta.85` (effect-auth-alchemy-postgres also `@effect/sql-pg ^4.1.0`). Effect 4.1 removed the root `Crypto` module in favour of `effect/crypto`; alchemy beta.84 and earlier import that removed module, and beta.85 peers on `effect ^4.1.0` itself.
  
  **Breaking — randomness and digests come from `effect/crypto`.** Services that yielded `Crypto.Crypto` now yield `SecureRandom.SecureRandom`, and the ones that hash (OAuth PKCE, the OIDC provider, WebAuthn, `HaveIBeenPwnedPlugin`) also yield `Digest.Digest`. Every `static layer` still provides both through `PlatformCrypto.layer`, so only code that builds a service from its raw `make` changes: provide `SecureRandom.layerWebCrypto` and `Digest.layerWebCrypto` (or your own implementations) where it provided `Crypto.Crypto`. The OTP primitives that took a `Crypto` instance (`generateBase32Secret` and friends) take a `SecureRandom` service instead. `OAuthProvider.generateAuthorizationUrl`, `generatePKCE` and `SsoService.signIn` add `Digest.Digest` to their requirements.
  
  `layerMemoryKeyValueStore` implements `KeyValueStore.keys`, which Effect 4.1 added to the interface. effect-auth-alchemy-cloudflare's `D1Client` names its driver (`SqlClient.driver` is `"d1"`).
- cc67083: Framework packages, form components, and adapter reworks.
  
  - The Svelte binding moved out of the client into its own package, `@thomasfosterau/effect-auth-svelte`, authored as Svelte 5 runes `.svelte` components, with six out-of-the-box headless form components: `SignInForm`, `SignUpForm`, `PasswordResetRequestForm`, `PasswordResetConfirmForm`, `MagicLinkForm`, `EmailOtpForm`. The client package no longer has `./react`, `./svelte`, `./vue`, or `./types` subpaths; wire types come from the core package's `Http` namespace, and the client's `emailOTP`/`phoneOTP` sections are now `emailOtp`/`phoneOtp`.
  - `@thomasfosterau/effect-auth-drizzle` supports PostgreSQL, SQLite, and MySQL through per-dialect table modules (`Pg`, `Sqlite`, `MySql`) over a structural database seam, and its store modules are namespaced with `make`/`layer` exports (`SessionStore.make`, `UserStore.layer`, `Requests.layer`, ...).
  - `@thomasfosterau/effect-auth-alchemy-cloudflare` was rebuilt: the bespoke D1 wrapper and hand-rolled stores are gone; a D1-backed `SqlClient` now drives the shared `@thomasfosterau/effect-auth/sql` stores, and the `AuthSchema` resource runs through the real Alchemy engine.
- 8213f5b: `purgeExpired` deletes the magic-link and email-OTP rows whose expiry has passed and reports how many it deleted from each table. No store deletes them on its own, and the sends that hide whether an account exists write one for any address, so a host schedules this (a cron trigger on Workers, a timer on a long-lived server) to keep the tables bounded. effect-auth/sql exports it over the ambient `SqlClient`; effect-auth-alchemy-cloudflare exports `purgeExpired(db)` over a D1 binding. The schema gains an `expires_at` index on each of the two tables, which `migrate` adds on the next run (#420).
- ca3abfb: Every SQL `createUser` seam (`EmailPasswordStore`, `OAuthUserStore`, `MagicLinkUserStore`, `EmailOtpUserStore` and `AdminUserStore`) resolves to core's `CreateUserResult`, `{ user, created: true }`: each is a plain `INSERT` with a fresh id, so every success is a new user (#406).
- 9ff7ded: The SQL `IdentifierStore` implements `replace`: it inserts the new identifier and deletes the old one inside `sql.withTransaction`, so a value another user holds is refused by the `(type, value)` unique index and the transaction rolls back with the old identifier in place. The release is a `DELETE … RETURNING` guarded on the old identifier's id, user, type and value: when it deletes nothing, the new identifier is deleted again and `replace` resolves to `null`, so of two concurrent replaces of the same identifier one succeeds (at PostgreSQL's default READ COMMITTED isolation; at stricter levels the losing call fails with a serialization error, surfaced as `AuthError`). On Cloudflare D1 (`@thomasfosterau/effect-auth-alchemy-cloudflare`), which has no transactions, the two statements autocommit in the same order, so a failure between them leaves the user holding both identifiers, never neither, and confirming an email change again releases the old one; the losing call of two concurrent replaces deletes its new identifier in a statement of its own, so a failure before it leaves the user holding both new identifiers (#381).

### Patch Changes

- 0def0c5: The `effect` peer range is now `^4.1.0` (was `>=4.1.0`), and effect-auth-alchemy-postgres's `@effect/sql-pg` peer is `^4.1.0` too. The floor is unchanged: the packages need `effect/crypto`, which first shipped in Effect 4.1. The caret form stops the range from claiming a future Effect 5 it was never tested against.
- 02df078: Publish from the library tooling standard (#222). Every package now takes its dependency versions
  from the workspace's strict pnpm catalog and its published peer ranges from `catalog:peers`, so the
  ranges consumers see are declared once; the published ranges themselves are unchanged. Releases are
  published by `pnpm publish` through npm OIDC trusted publishing (provenance is left to npm, never forced). The packages' `build` / `test` / `typecheck` scripts moved into Vite+ tasks
  (`build`, `test:unit`, `check`), so the published manifests no longer carry them.
- cbeda0d: Document the supported dialects. `@thomasfosterau/effect-auth/sql` supports SQLite, Cloudflare D1 and PostgreSQL. MySQL is not supported: its upserts and counters use `ON CONFLICT`, which MySQL lacks, so MySQL users should take `@thomasfosterau/effect-auth-drizzle`'s MySQL tables (#260). `@thomasfosterau/effect-auth-alchemy-cloudflare`'s module docs say the sql DDL is valid on SQLite, D1 and PostgreSQL, not MySQL.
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
