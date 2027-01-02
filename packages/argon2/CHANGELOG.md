# @thomasfosterau/effect-auth-argon2

## 0.23.0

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

- e357cc2: Spell out the one-letter parameter names in the declarations and doc comments, so an editor shows what each argument is. Behaviour is unchanged.
- Updated dependencies [8ae1a50]
- Updated dependencies [e357cc2]
  - @thomasfosterau/effect-auth@0.21.2

## 0.21.1

### Patch Changes

- 125cd0a: Bundlers can drop the parts of effect-auth the Argon2id hasher doesn't use. Importing it no longer pulls in password reset, WebAuthn and the OIDC provider, which is about 300 kB less minified code for a Worker to load at startup.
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

- 207e557: Share Argon2 cost profiles, verify limits, configuration checks, input guards and PHC header decoding between the core and WebAssembly hashers. Preserve legacy argon2i/argon2d verification and the workerd memory ceiling, and enforce the shared stored-hash bounds before either KDF runs.
- Updated dependencies [207e557]
- Updated dependencies [c8d1102]
  - @thomasfosterau/effect-auth@0.17.2

## 0.17.1

### Patch Changes

- @thomasfosterau/effect-auth@0.17.1

## 0.17.0

### Patch Changes

- e82fe2a: Small cleanups from the architecture audit: second-factor gate adapters keep the domain error as `cause` on the `AuthError` they raise (the shared `totpSecondFactorGate` is exported from `MultiFactor` and reused by `TrustedDevice`); `PasswordHasher.needsRehash` now returns `Effect<boolean, HashingError>` instead of a synchronous boolean, removing `Effect.runSyncExit` from library code (breaking for custom hashers); an orphaned JSDoc on `requireUsableConfig` is moved to the function it documents.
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

- e9822da: Bound concurrent password hashing. `Password.withConcurrency(hasher, permits?)` runs at most `permits` of a hasher's `hash` and `verify` calls at once (an `effect/Semaphore`; the rest wait), so a burst of sign-ins, decoy verifies included, no longer holds a memory-hard KDF's memory for every attempt at once. `Password.argon2idHasherLayer` and effect-auth-argon2's `argon2HasherLayer` apply it by default, at `Password.defaultHashingConcurrency()` (the runtime's reported parallelism, 1 on Workers, else 4); their new `concurrency` option sets the bound, and `false` removes it. A bound that is not a positive integer throws `Password.HashingConcurrencyConfigError` when the layer is built.
- 0880509: Passwords are NFC-normalised and new ones meet a stricter default policy.
  
  - Every built-in hasher (PBKDF2, scrypt, Argon2id, and effect-auth-argon2's) hashes the Unicode NFC form of a password, through the new `Password.normalizingHasher`. `verify` tries the NFC form, then the form as typed, so hashes written before still verify; the password sign-ins then replace such a hash. `PasswordHasher` and `MultiAlgorithmVerifier` gain an optional `check` (`{ valid, rehash }`), and `Password.checkPassword` and `Password.normalizePassword` are new.
  - **Breaking:** the default minimum length of a new password (sign-up, change, set, reset) is 15, or 8 for an account the `SecondFactorGate` requires a second factor of, judged when the password is set; it was 8 for every account. `minPasswordLength` also accepts `{ withSecondFactor, withoutSecondFactor }`; a number still applies to every account. Existing passwords keep verifying.
  - **Breaking:** lengths count Unicode code points of the NFC form, not UTF-16 code units.
  - **Breaking:** a new password that starts or ends with whitespace is refused (`PasswordPolicyError` with code `PASSWORD_SURROUNDING_WHITESPACE`; `PasswordResetError` from `resetPassword`), never trimmed. `rejectSurroundingWhitespace: false` turns it off.
  - `resetPassword` checks the new password once the token's account is known, and a refusal no longer spends the token.
- 3e52af5: Passkeys can now be post-quantum. `WebAuthnService` offers ML-DSA-65, ML-DSA-44 and ML-DSA-87 (RFC 9964; COSE -49, -48, -50) ahead of ES256, RS256 and EdDSA wherever the runtime can verify them (Node 24.7 or later, or Cloudflare Workers with the `webcrypto_modern_algorithms` flag), and verifies them at sign-in; `postQuantum: false` turns this off. A registration may now use only an algorithm the service offered. `Cipher` gains `mlDsaPublicKeyToSpkiDer` and `supportsMlDsa`, and `SpkiAlgorithm` the ML-DSA names. The `effect` peer of every package is now `^4.2.0`, the first release with ML-DSA in `effect/crypto`.

### Patch Changes

- f09d797: Depend on `@thomasfosterau/argon2` 0.2 at runtime and drop the copy of its 0.1.1 wasm the adapter embedded. The hasher now calls that package's `hash` and `verify`, which take the costs, salt and verify limits; hashes are unchanged byte for byte, and existing hashes keep verifying.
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

## 0.4.3

### Patch Changes

- Updated dependencies [57fa0fd]
- Updated dependencies [36735ea]
  - @thomasfosterau/effect-auth@0.12.0

## 0.4.2

### Patch Changes

- Updated dependencies [28615db]
- Updated dependencies [76a2188]
  - @thomasfosterau/effect-auth@0.11.0

## 0.4.1

### Patch Changes

- Updated dependencies [4ce6b39]
  - @thomasfosterau/effect-auth@0.10.0

## 0.4.0

### Minor Changes

- da1f711: `argon2Hasher` now implements `needsRehash`: a stored hash weaker than the configured costs (another variant, a lower `m`, `t` or `p`, or a shorter salt or digest), or one `verify` refuses, is re-hashed on the user's next successful sign-in.
  
  On Cloudflare Workers the verify ceiling's default `maxMemoryKiB` is now `65536` (64 MiB, the new `workerdVerifyLimits`) rather than `131072`, a Workers isolate's whole memory, so one verify at the ceiling cannot exhaust it. A configured `memoryCost` above it raises it to that cost, and a configured `maxMemoryKiB` still wins. A Workers deployment holding stored hashes over 64 MiB must set `maxMemoryKiB` to keep verifying them. The README says what to set on Workers.
- 9b2c5ce: Effect idioms audit.
  
  **Breaking:**
  
  - `Authorizer.layer` and `Rbac.layer` fail with the new `Authorizer.PolicyValidationError` (a `Schema.TaggedError`) when a policy does not validate, instead of an `AuthError` subclass. Match on `_tag === "PolicyValidationError"` rather than `instanceof AuthError`, and widen a layer's annotated error type to include it.
  - The SQL RBAC reads (`readRbacPolicies` and `makeRbacEntityResolver`'s `resolve`) fail with `AuthError` on a database failure instead of dying, so `readRbacPolicies` now has an `AuthError` error channel. Handle it where you build the `Authorizer` from it.
  - The Argon2 hashers (`Password.argon2Hasher` and the argon2 package's `argon2Hasher`) throw `Password.Argon2ConfigError` instead of a `RangeError` for a configuration whose hashes would not verify. Catch it by class or by `_tag`.
  
  **Other changes:**
  
  - The argon2 hasher draws salts from a `SecureRandom` service. Its new `random` option takes one, and it defaults to core's Web Crypto `PlatformCrypto.instance`.
  - Generated user, identifier and policy-link ids are UUIDv4s from `SecureRandom` rather than `crypto.randomUUID`. They have the same format as before.
- aa4e451: **Breaking:** every package follows Effect's export layout. The root barrel re-exports each public module as a PascalCase namespace and nothing flat, and each module is also its own PascalCase subpath.
  
  - `@thomasfosterau/effect-auth`: `Auth.SessionService` becomes `Auth.SessionService.SessionService`, `Auth.User` (the record) becomes `Auth.Types.User`, and `Auth.AuthError` becomes `Auth.Errors.AuthError`. A named import moves to its module's subpath: `import { SessionService } from "@thomasfosterau/effect-auth/SessionService"`.
  - The cluster subpaths are PascalCase: `./Email`, `./OAuth`, `./Password`, `./Plugins`, `./MultiFactor` and `./Ladder` replace `./email`, `./oauth`, `./password`, `./plugins`, `./multifactor` and `./ladder`. The subpaths that gate an optional peer or a runtime stay as they are: `./http`, `./client`, `./client/atoms`, `./client/testing`, `./sql`, `./saml`, `./scrypt` and `./testing`.
  - `utils` is now the `Normalize` module (`Auth.Normalize.normalizeEmail`).
  - Each adapter's root exports one namespace per module, for example `Drizzle.Layers.layer`, `Drizzle.Database.databaseLayer`, `SvelteKit.Handle.handle`, `Argon2.Argon2.argon2Hasher`, `AuthD1.Storage.layer` and `Postgres.Postgres.layer`. Each module is also a subpath (`@thomasfosterau/effect-auth-drizzle/Layers`).
- f0e7e63: **Breaking:** options objects spell an optional member `readonly x?: T`, without `| undefined`, as in the core. Under `exactOptionalPropertyTypes`, a caller holding a value that may be `undefined` leaves the key out instead of passing `x: undefined`. This covers the SvelteKit `handle` and credential-action options, the Drizzle column maps and store options, the Argon2 cost options and the D1 client's `spanAttributes`.

### Patch Changes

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

## 0.3.2

### Patch Changes

- f3e1da7: Add an Argon2id password hasher to the core over `effect/crypto`'s `Password` service: `Password.argon2idHasherLayer(options?)` (a `Layer<PasswordHasher, never, Kdf>`) and `Password.argon2idHasher(passwords, options?)`, with `argon2DefaultProfile`, `argon2ServerProfile` and `argon2DefaultVerifyLimits`. Provide `NodeCrypto.layerKdf` from `@effect/platform-node` or `@effect/platform-bun` (Node.js 24.7+ or Bun 1.4+). Hashes are the same `$argon2id$v=19$…` PHC strings effect-auth-argon2 writes, so stored hashes verify unchanged; a stored hash over the verify ceiling is refused before the KDF runs.
  
  **Breaking:** the core's `effect` peer is now `^4.1.5`, the release that added `effect/crypto`'s `Password` module. effect-auth-alchemy-cloudflare and effect-auth-alchemy-postgres raise their `effect` peer to `^4.1.5` with it.
  
  effect-auth-argon2 stays the Argon2id for Cloudflare Workers and other runtimes whose `Kdf` has no Argon2id; its docs now say so.
- Updated dependencies [f3e1da7]
- Updated dependencies [7635b1e]
- Updated dependencies [3fa7b9a]
- Updated dependencies [7d4de4b]
  - @thomasfosterau/effect-auth@0.8.0

## 0.3.1

### Patch Changes

- Updated dependencies [db2a726]
- Updated dependencies [93a9153]
  - @thomasfosterau/effect-auth@0.7.0

## 0.3.0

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

## 0.2.0

### Minor Changes

- 32194a7: Bound the costs `verify` will run for a stored hash (#752, security). This is a breaking change on 0.x: some stored hashes that verified before are now refused, the constructors can throw, and there are new exports.
  
  `verify` read `m`, `t` and `p` from the stored PHC string and ran any positive value, so a corrupt or attacker-written hash (through a store-level compromise or a bring-your-own store bug) could demand gigabytes of memory or billions of iterations on the next sign-in; since the wasm memory is kept for the isolate's life, on Workers that killed the isolate for every request it served. `verify` now refuses, with a `HashingError` and before the kernel runs:
  
  - a stored hash over a ceiling set by three new options: `maxMemoryKiB` (default `131072`, 128 MiB), `maxIterations` (default `10`) and `maxParallelism` (default `8`), named as in `@thomasfosterau/argon2`'s `verify`. The defaults sit above `serverProfile`, so every hash this package writes verifies; a hash written elsewhere with higher costs needs the ceiling raised;
  - a stored hash whose parameter segment repeats a name or carries one other than `m`, `t` and `p` (`m=4294967295,m=256` used to read as `m=256`), so the ceiling always judges the costs the kernel would run;
  - a stored hash longer than 512 characters, before it is copied into wasm memory (an honest one is at most about 210).
  
  `argon2Hasher` and `argon2HasherLayer` now throw a `RangeError` when a cost (`memoryCost`, `timeCost`, `parallelism`) or a limit is not a positive integer, or when the configured costs exceed the ceiling, since that hasher would write hashes it refuses to verify; raise the ceiling with the costs. New exports: `Argon2VerifyLimits`, `defaultVerifyLimits`, `resolveVerifyLimits`.

### Patch Changes

- 3233b1c: Hash and verify on Cloudflare Workers (#744). The hasher ran on `hash-wasm`, which compiles its wasm lazily on the first hash; workerd refuses wasm compilation inside a request, so every sign-up and sign-in on a deployed Worker failed with `CompileError: WebAssembly.compile(): Wasm code generation disallowed by embedder`. The backend is now the RustCrypto `argon2` crate as built by `@thomasfosterau/argon2` 0.1.1, embedded as a base64 string and compiled once at module scope, and `hash-wasm` is no longer a dependency. The API, the PHC format and the defaults (`m=19456,t=2,p=1`, 16-byte salt, 32-byte digest) are unchanged, and hashes written by 0.1.x verify.
  
  A Worker needs a compatibility date of 2025-06-01 or later, or the `allow_eval_during_startup` flag on an older one: before that date workerd refuses wasm compilation at startup too, and the Worker fails to start. Before 2026-08-04 it also needs `nodejs_compat`: this package imports no `node:` module, but `@thomasfosterau/effect-auth`'s root imports `node:crypto` (the README used to say no flag was needed). It needs no bundler configuration, since the wasm is not a `.wasm` import. The embedded wasm is `@thomasfosterau/argon2`'s (MIT); the RustCrypto crates it is compiled from are MIT OR Apache-2.0. A stored hash whose salt is longer than 48 bytes or whose digest is longer than 64 bytes, which this package never wrote, is now a `HashingError` instead of verifying.
- Updated dependencies [6a451ad]
- Updated dependencies [6a451ad]
- Updated dependencies [6a451ad]
  - @thomasfosterau/effect-auth@0.5.1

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

- 51edf74: Built for Effect `4.1` (#501, #499).
  
  **Breaking peer ranges:** every package above now requires `effect ^4.1.0`, and the Alchemy packages require `alchemy` `2.0.0-beta.85` (effect-auth-alchemy-postgres also `@effect/sql-pg ^4.1.0`). Effect 4.1 removed the root `Crypto` module in favour of `effect/crypto`; alchemy beta.84 and earlier import that removed module, and beta.85 peers on `effect ^4.1.0` itself.
  
  **Breaking — randomness and digests come from `effect/crypto`.** Services that yielded `Crypto.Crypto` now yield `SecureRandom.SecureRandom`, and the ones that hash (OAuth PKCE, the OIDC provider, WebAuthn, `HaveIBeenPwnedPlugin`) also yield `Digest.Digest`. Every `static layer` still provides both through `PlatformCrypto.layer`, so only code that builds a service from its raw `make` changes: provide `SecureRandom.layerWebCrypto` and `Digest.layerWebCrypto` (or your own implementations) where it provided `Crypto.Crypto`. The OTP primitives that took a `Crypto` instance (`generateBase32Secret` and friends) take a `SecureRandom` service instead. `OAuthProvider.generateAuthorizationUrl`, `generatePKCE` and `SsoService.signIn` add `Digest.Digest` to their requirements.
  
  `layerMemoryKeyValueStore` implements `KeyValueStore.keys`, which Effect 4.1 added to the interface. effect-auth-alchemy-cloudflare's `D1Client` names its driver (`SqlClient.driver` is `"d1"`).
- 8d904a6: Built for Effect `4.0.0-rc.118`.
  
  Every package above requires `effect >=4.0.0-rc.118`. The published `dist/` imports rc.118's module paths (`effect/http-api`, `effect/http`, `effect/sql`, `effect/persistence`, `effect/process`, and so on), which earlier Effect releases don't have, so install `effect` and any `@effect/*` companion at rc.118 or later.
  
  - **An empty encryption secret is a configuration error.** The stock config providers read an empty environment variable as absent, which would silently turn encryption at rest off. So `JWT_ENCRYPT_PRIVATE_KEY_SECRET=""`, `OAUTH_ENCRYPT_TOKENS_SECRET=""` and `TWO_FACTOR_ENCRYPT_SECRET=""` fail `jwtServiceConfig`, `oauthServiceOptionsConfig` and `multiFactorConfig` at startup with a `ConfigError` naming the variable ("set but empty"). An **unset** variable means encryption is off. Unset or fix any such variable that your templating or secrets manager renders as `""`. Empty `JWT_ISSUER` and `TRUSTED_DEVICE_SECRET` fail as missing, and an empty `TRUSTED_DEVICE_MAX_AGE_MS` uses its default (#252).

### Patch Changes

- 89802ec: Built and tested against Effect `4.0.0`. The `effect` peer floor is unchanged (`>=4.0.0-rc.118`), so consumers still on `4.0.0-rc.118` keep working; `@effect/*` companions such as `@effect/sql-pg` should match whichever `effect` you install.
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
