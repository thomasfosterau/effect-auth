# @thomasfosterau/effect-auth-sveltekit

## 0.23.0

### Minor Changes

- 54d715f: Setting up an app takes one layer and, on SvelteKit, one call.
  
  - **`Auth.Services.layer`** (also `@thomasfosterau/effect-auth/Services`) holds every service `Http.make` requires: sessions, users, email and password, verification, password reset, the rate limiter and the root secret. Give it your stores and an `EmailSender`. Verification and password-reset emails carry the link to your page as `params.url`.
  - **`SvelteKit.make`** (`@thomasfosterau/effect-auth-sveltekit`) runs auth inside a SvelteKit app and answers the `handle` hook, which also serves the auth API, and the `signIn`, `signUp` and `signOut` form actions.
  - **`Preset.layerMigrated(Migrator)`** (`@thomasfosterau/effect-auth-orm`) migrates the database and provides every store over it.
  - **`@thomasfosterau/effect-auth-sveltekit` now has a required peer, `@thomasfosterau/effect-jsonapi`**, which the auth handler needs. Install it beside the package.
  - **`emailCallbacks` wires straight into the services.** `sendVerificationEmail`, `sendResetPassword` and `sendMagicLink` fail with the error their configs expect (`EmailVerificationError`, `PasswordResetError`, `MagicLinkError`), with the `AuthError` they used to fail with as its `cause`.
  - `memoryStores` in `@thomasfosterau/effect-auth/testing` includes `PasswordResetUserStore`, so a password reset works over it.
- b30300b: - **`signOutAction`**: a form action that ends the session at the auth handler, clears its cookies and redirects.
  - **A taken address is its own failure.** `CredentialFailureKind` gains `conflict` (form status 409) for a sign-up the handler refuses with `409`, which used to read as `unavailable` ("Sign-in is unavailable right now"). Code that matches every kind needs a case for it.
  - **`credentialAction` keeps its failure's type with SvelteKit's own `fail`**, so `form.kind`, `form.message` and `form.fields` type-check on the page. They were `unknown`.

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

- 54dd0ed: `Http.make`'s CSRF check reads Fetch Metadata first. A write's `Sec-Fetch-Site` decides before its `Origin`: `same-origin` passes, `same-site` and `cross-site` pass only with an `Origin` that is the request's own or in `trustedOrigins`, and `none` or an unknown value is refused (`403`). Without it, `Origin` and then `Referer` decide as before.
  
  **Breaking:** a write that carries the session cookie (or the multi-session device list) and none of `Sec-Fetch-Site`, `Origin` and `Referer` is now refused with `403`. Bearer and API-key callers send no cookie and are unaffected. A server-side caller that forwards a browser's cookie must forward its `Origin` or `Sec-Fetch-Site` too: `RemoteSession` now forwards `sec-fetch-site` by default (`defaultForwardedHeaders`), and the SvelteKit actions forward it beside `origin`. To roll the check out, set `csrf: { fetchMetadata: "report" }`, which logs each request the check would refuse and applies only the `Origin` / `Referer` check. `./client/testing`'s `makeCookieJarFetch` sends `Sec-Fetch-Site: same-origin`, as a browser does.
- 3e52af5: Passkeys can now be post-quantum. `WebAuthnService` offers ML-DSA-65, ML-DSA-44 and ML-DSA-87 (RFC 9964; COSE -49, -48, -50) ahead of ES256, RS256 and EdDSA wherever the runtime can verify them (Node 24.7 or later, or Cloudflare Workers with the `webcrypto_modern_algorithms` flag), and verifies them at sign-in; `postQuantum: false` turns this off. A registration may now use only an algorithm the service offered. `Cipher` gains `mlDsaPublicKeyToSpkiDer` and `supportsMlDsa`, and `SpkiAlgorithm` the ML-DSA names. The `effect` peer of every package is now `^4.2.0`, the first release with ML-DSA in `effect/crypto`.

### Patch Changes

- 26750ab: Absence is an `Option` in the rest of the core's public API (breaking), and `effect/prefer-option-over-null` now holds everywhere in the core:
  
  - `SessionResolution`: a `CredentialSource`'s `header` and `cookie` answer `Option<string>`, and `extractApiKey` and `extractSessionToken` answer `Option<string>`.
  - `Hooks.authenticationSubject` answers `Option<string>` (`None` for an attempt that names no account).
  - `OutboundHttp.UrlPolicy` (and so `IdpUrlPolicy`, `allowAnyUrl`) answers `Option<string>`: the refusal, or `None` to allow.
  - `Redirect.safeRedirect` takes the target as a `string` or an `Option<string>`; `null` and `undefined` are no longer accepted.
  - `CacheControl.mergeNoStore` takes the existing header as an `Option<string>`.
  - `KeyValueStores.KeyValueStoreTake`'s `take` answers `Option<string>`.
  - `ManagedUser.verifiedDomains` and `isManagedUser` take the domain store as an `Option`.
  - `OwnedAccess.OwnedRow`'s `ownerId` is an `Option<string>`.
  - `RemoteJwks`: a `Pick` and `KeySet.key` answer `Option<JsonObject>`.
  - `SessionCookieCache.resolveSessionCache` and `encodeSessionCacheCookie` answer an `Option`.
  - `TrustedDevice.TrustedDeviceCookieRef` holds an `Option<string>`.
  - `User.onlyAttributes` answers `Option<Attributes>`.
  - `OptionalSecretConfig.optionalSecret` is a `Config<Option<Redacted>>`.
  - `Jwt.remoteJwksVerifier`'s `tokenType: false` skips the `typ` check (was `null`).
  - `Email.SecondFactorCheck` and `Email.secondFactorChallenge` answer `Option<SecondFactorChallenge>`: `None` when no second factor is due.
  - `Http.RemoteSessionOptions.clientAddress` answers `Option<string>`.
  - `Sso.SamlCallbackOptions.browserState` is an `Option<string>`.
  
  The SvelteKit credential actions pass their redirect target to `safeRedirect` as an `Option`; their behaviour is unchanged.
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

- aa4e451: **Breaking:** every package follows Effect's export layout. The root barrel re-exports each public module as a PascalCase namespace and nothing flat, and each module is also its own PascalCase subpath.
  
  - `@thomasfosterau/effect-auth`: `Auth.SessionService` becomes `Auth.SessionService.SessionService`, `Auth.User` (the record) becomes `Auth.Types.User`, and `Auth.AuthError` becomes `Auth.Errors.AuthError`. A named import moves to its module's subpath: `import { SessionService } from "@thomasfosterau/effect-auth/SessionService"`.
  - The cluster subpaths are PascalCase: `./Email`, `./OAuth`, `./Password`, `./Plugins`, `./MultiFactor` and `./Ladder` replace `./email`, `./oauth`, `./password`, `./plugins`, `./multifactor` and `./ladder`. The subpaths that gate an optional peer or a runtime stay as they are: `./http`, `./client`, `./client/atoms`, `./client/testing`, `./sql`, `./saml`, `./scrypt` and `./testing`.
  - `utils` is now the `Normalize` module (`Auth.Normalize.normalizeEmail`).
  - Each adapter's root exports one namespace per module, for example `Drizzle.Layers.layer`, `Drizzle.Database.databaseLayer`, `SvelteKit.Handle.handle`, `Argon2.Argon2.argon2Hasher`, `AuthD1.Storage.layer` and `Postgres.Postgres.layer`. Each module is also a subpath (`@thomasfosterau/effect-auth-drizzle/Layers`).
- f0e7e63: **Breaking:** options objects spell an optional member `readonly x?: T`, without `| undefined`, as in the core. Under `exactOptionalPropertyTypes`, a caller holding a value that may be `undefined` leaves the key out instead of passing `x: undefined`. This covers the SvelteKit `handle` and credential-action options, the Drizzle column maps and store options, the Argon2 cost options and the D1 client's `spanAttributes`.
- 898eb41: The SvelteKit adapter and `Http.RemoteSession` no longer forward the browser's own `x-forwarded-for` and `cf-connecting-ip` to the auth service, since off Cloudflare the browser chose their values. They send the client address the app knows in one header instead (`x-forwarded-for` by default), which the auth service trusts with `ClientIP.trustedHeader`.
  
  - `RemoteSession.make` takes `clientAddress` and `clientAddressHeader`, and `read`, `readApiKey`, `relay` and `resolveAtEdge` take a per-call `clientAddress`. Forward the browser's headers as before with `headers: { also: ["cf-connecting-ip"] }` when an edge in front of the app sets them.
  - `relay` answers `400` without a call when the target would leave the auth service's origin (a pathname starting `//` or `/\`).
  - SvelteKit's `ActionEvent` and `HandleEvent` gain `getClientAddress`. The credential helpers send it by default (`clientAddress`, `clientAddressHeader`, and `forwardClientIpHeaders` to opt back in).
  - `handle`'s `lookup` receives the event and may answer a `SessionLookup` (what `RemoteSession.read` answers). The hook appends its `Set-Cookie` lines to the response, so the cache cookie keeps refreshing and a stale cookie is cleared, except for an API-key or bearer caller.

### Patch Changes

- e9c5876: Import every Effect module from its own entry point (`effect/Effect`, `effect/Layer`, …) rather than the `effect` barrel. The emitted `dist/` and `.d.ts` change their import specifiers only; no API or behaviour changes.
- cbbacba: Shorten each package README to what the package is, how to install it, one example, its entry points and links. The detail moved, unchanged, to guides under `docs/guides/` in the repository: getting started, authorization, sign-in methods, abuse protection, the HTTP API, storage, the browser client reference, SAML, testing, Drizzle, Svelte, SvelteKit, Alchemy and Argon2id.
- e5e6c5c: `handle`, `HandleOptions` and `FailurePolicy` carry the lookup's error type, so `onDegraded` receives a `Cause` of that error rather than of `unknown`. Both type parameters default to `unknown`, so existing annotations still compile.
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

- Updated dependencies [c5bf0f2]
- Updated dependencies [1704b6b]
- Updated dependencies [1a1bb2d]
- Updated dependencies [d8c7881]
- Updated dependencies [93c2ff0]
- Updated dependencies [167ef03]
- Updated dependencies [fa1eacb]
- Updated dependencies [a25f872]
  - @thomasfosterau/effect-auth@0.6.0

## 0.2.3

### Patch Changes

- Updated dependencies [efad4fb]
- Updated dependencies [c0f9b73]
- Updated dependencies [ca639d5]
- Updated dependencies [1f75f76]
- Updated dependencies [6f37516]
- Updated dependencies [05f7c10]
- Updated dependencies [90e1793]
  - @thomasfosterau/effect-auth@0.5.0

## 0.2.2

### Patch Changes

- Updated dependencies [2a2252c]
- Updated dependencies [6b7ffa8]
  - @thomasfosterau/effect-auth@0.4.0

## 0.2.1

### Patch Changes

- 9b63f86: **Security hardening (#631):** every adapter now depends on `@thomasfosterau/effect-auth` through a caret range (`^0.x.y`) instead of an exact pin. A consumer who upgrades the core within a minor (say, for a security patch) gets one copy of it, and no adapter keeps running a nested, unpatched core of its own. Under 0.x a caret range covers one minor, so the adapters are released with every core minor.
  
  **effect-auth-drizzle (#635):** the `drizzle-orm` peer range is bounded to the tested lines, `>=0.44.0 <0.46.0 || >=1.0.0-rc.5 <2`, and a new drizzle minor joins it once CI has run against it. The unused optional `@types/pg` peer is dropped.
- cc2bac6: Import Effect's helper modules (`Array`, `Option`, `Predicate`, `Record`, `Schema`, `String`) from their own entry points (`effect/Array`, …) rather than the `effect` barrel. The emitted `dist/` and `.d.ts` change their import specifiers only; no API or behaviour changes.
- 1e7d8f4: **Security fix (#581), breaking:** the raw session token no longer reaches a response body, so `HttpOnly` protects it again. Before, the `id` of the `sessions` resource that `POST /sessions`, `POST /users`, `POST /second-factor-challenges/verifications`, `POST /email-verifications/redemptions` and `GET /sessions/current` answered was the session cookie's value, and `Authorization: Bearer <that id>` was accepted, so any script on the origin could read and replay the session. Every session resource is now named by its stored id, the SHA-256 digest of the token, which is not a credential; the one session has one id across `GET /sessions`, `GET /sessions/:id`, `DELETE /sessions/:id`, `device-sessions` and `impersonations`. The token reaches a client only in the `HttpOnly` session cookie and, in the existing opt-in bearer mode (`cookie.bearerMode`), the `set-auth-token` header.
  
  - **`SessionService.createSession` returns `{ session, token }`** (`Types.IssuedSession`, new), and `Session.id` is always the stored id: `validateSession` and `setSessionAttributes` answer the session under its digest. Every sign-in result carries `token` beside `session` (`AuthResult`, `AuthLifecycleResult`, `MagicLinkResult`, `EmailOtpAuthResult`, `PhoneOtpAuthResult`, `OAuthSignInResult`, `SsoSignInResult`, `GoogleOneTapSignInResult`, `AnonymousResult`, `DevicePollResult`, `MultiFactorVerifyResult`, `OtpSecondFactorVerifyResult`, `redeemOneTimeTokenForSession`); `AdminService.impersonateUser` returns `{ session, token }`. Set the cookie from `token`, not `session.id`.
  - **`revokeOtherSessions(userId, keepSessionId)` and `setSessionAttributes(storedSessionId, …)` take the stored id** (`session.id` as the services answer it), as `revokeSessionById` already did; `EmailPasswordService.changePassword`'s `currentSessionId` is that id too. `validateSession` and `invalidateSession` still take the raw token.
  - **`afterSignOut` observes the stored id**, not the token, so `AuditPlugin`'s `auth.signOut` log no longer records a credential. `afterCreateSession` and `afterValidateSession` see sessions under their stored id.
  - `CurrentSession` and the signed session-data cache cookie hold the digest; a cache cookie issued before this release no longer matches and falls back to one store read.
  - `./client`: `getSession()`, `listSessions()` and the cross-tab `BroadcastChannel` message carry the stored id, which `revokeSession` takes (revoking the current session's id now signs it out). `Http.RemoteSession.read` resolves the session under its stored id.
  - `@thomasfosterau/effect-auth-sveltekit`: with this core, `event.locals.auth.session` carries no credential, so a `load` that returns it no longer serializes the token into the page. No API change.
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

## 0.2.0

### Minor Changes

- 23a9904: Credential helpers for SvelteKit remote functions (#487). `credentialForm` builds a remote `form()` handler: it sets the session cookie and redirects to the `safeRedirect`-validated target, or returns the pending step or a failure whose `kind` tells `invalid` (`400`/`401`) from `rate-limited` (`429`) and `unavailable`. `credentialCommand` builds a remote `command()` handler that answers the whole result, with the target as `location`, since a command cannot redirect. Both take `getRequestEvent` (and `redirect`) from the app, so the package still has no `@sveltejs/kit` dependency. `credentialAction` now wraps the same `submitCredential`, which is exported. `CredentialRequestOptions<Input, Fields>` generalizes `CredentialActionOptions` (now its `FormData` case), with a new `target` option for reading the post-sign-in target from the input.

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
- ce56aeb: **Breaking (HTTP):** sign-in, sign-up and the flows that prove an address are JSON:API resources (#205). They take `application/vnd.api+json` documents and answer JSON:API documents and error documents.
  
  | Before                                                                                                                                                  | Now                                                                                                                                                                                       |
  | ------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
  | `POST /sign-in`, `/sign-in/username`, `/sign-in/email-otp`, `/sign-in/phone-otp`, `/sign-in/anonymous`, `/sign-in/google-one-tap`, `/magic-link/verify` | `POST /sessions`, its write-only `credential` attribute tagged by `method` (`password`, `username`, `email-otp`, `phone-otp`, `anonymous`, `google-one-tap` with `idToken`, `magic-link`) |
  | `POST /multi-factor/verify-totp`, `/multi-factor/verify-backup-code`                                                                                    | `POST /second-factor-challenges/verifications` (`method`: `totp` / `backup-code`; the challenge as a relationship)                                                                        |
  | `POST /sign-up`                                                                                                                                         | `POST /users`                                                                                                                                                                             |
  | `POST /email-otp/send`, `/phone-otp/send`, `/magic-link/send`                                                                                           | `POST /otp-challenges` (`channel`: `email` / `phone` / `magic-link`)                                                                                                                      |
  | `POST /email-verification/send` · `/email-verification/verify`                                                                                          | `POST /email-verifications` · `POST /email-verifications/redemptions` (the token)                                                                                                         |
  | `POST /password-reset/request` · `/password-reset/reset`                                                                                                | `POST /password-resets` · `POST /password-resets/redemptions` (the token)                                                                                                                 |
  | `GET /sign-in/google-one-tap/nonce`                                                                                                                     | `POST /google-one-tap-nonces` (the nonce is the resource's id)                                                                                                                            |
  
  - A sign-in or sign-up that issues a session answers `201` with the `sessions` resource, its user in `included` and `meta.needsEmailVerification`. One that issues none answers `202`: with the `second-factor-challenges` resource to redeem, or with only `meta.needsEmailVerification` when the address must be verified first. The second-factor answer no longer carries the user.
  - Under `antiEnumeration`, `POST /users` answers a fresh address and a held one with the same `202` and no user at all, so neither answer names an id (#195, #414).
  - The sends (`otp-challenges`, `email-verifications`, `password-resets`) answer `202` with no body; a password reset answers `204`; an email verification answers `201` with the session when it signs the user in, else `204`.
  - The default IP rate-limit rules follow the paths: `POST /sessions` (every sign-in method, now including magic-link verification), `POST /users`, `POST /otp-challenges`, `POST /password-resets` and the second-factor verifications.
  - No secret travels in a URL: the reset, verification and second-factor challenge tokens are sent in the request body, so access logs, `Referer` headers and rate-limit keys never carry them.
  - A rate-limit rule whose `path` is a regex now counts every path it matches in one bucket per client address (it was one bucket per path), so a caller cannot reset its count by varying the path.
  - effect-auth/client: the sign-in, sign-up and verification methods keep their arguments and resolve with the new `AuthResult`, whose `user` is present only when a session was issued. `continueChallenge` takes an `AuthResult`. The Svelte binding's form `AuthSuccess` type follows it.
  - effect-auth-sveltekit: `credentialAction` sends its body as `application/vnd.api+json` by default (`contentType` overrides it), so an action for `POST /sessions` posts a `sessions` document.
- 36788a7: New package (#200, ADR-0021): the server side of effect-auth in a SvelteKit app. `handle(options)` is the `handle` hook. It resolves the session before `load` through `SessionResolution`, with the cookieless skip and an explicit fail-open or fail-closed choice, sets `event.locals.auth`, and forces `Cache-Control: private, no-store` on pages rendered for a signed-in viewer, after authentication. `credentialAction(kit, options)` is the form action for the credential flows. It relays the auth handler's `Set-Cookie` through `event.cookies`, redirects (303) only to a `safeRedirect`-validated target, and reports `400`/`401`, `429` (with `Retry-After`) and service faults as distinct failures. It is typed structurally against SvelteKit's `RequestEvent`, so it does not depend on `@sveltejs/kit`.
- 95cc6fc: `credentialAction` no longer redirects on a `202 Accepted`, which the auth handler answers when it issued no session: a second factor is pending, the address must be verified first, or a sign-up ran under `antiEnumeration` (#497). It returns a `CredentialPending` (`{ kind: "pending", secondFactor, needsEmailVerification, fields }`) as the action's data, carrying the challenge's `token` and `expiresAt` when a second factor is pending, so the form can show its code step or a check-your-inbox step. A `202` whose body is not the handler's pending document reports as `unavailable`. Any other 2xx still relays `Set-Cookie` and redirects. The action's return type is now `Promise<Failure | CredentialPending<Fields>>`.

### Patch Changes

- 0def0c5: The `effect` peer range is now `^4.1.0` (was `>=4.1.0`), and effect-auth-alchemy-postgres's `@effect/sql-pg` peer is `^4.1.0` too. The floor is unchanged: the packages need `effect/crypto`, which first shipped in Effect 4.1. The caret form stops the range from claiming a future Effect 5 it was never tested against.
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
