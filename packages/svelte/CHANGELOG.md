# @thomasfosterau/effect-auth-svelte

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

### Minor Changes

- 13918e1: WebAuthn Level 3 features for passkeys:
  
  - `WebAuthnConfig.relatedOrigins` lets other sites use the relying party's passkeys, and `Http.make` lists them at `GET /.well-known/webauthn`.
  - `WebAuthnConfig.hints` reaches the creation and request options.
  - `WebAuthnConfig.prf` asks for the PRF extension and records whether a passkey supports it (`prfEnabled`).
  - The browser client adds `passkeys.upgrade()` (a passkey with no prompt after a password sign-in), `passkeys.syncWithAuthenticator()` and `passkeys.capabilities()`, keeps password managers in step through the Signal API, and uses the browser's own JSON helpers when it has them.
  - effect-auth-svelte adds `PasskeyUpgrade`.
  
  A passkey sign-in naming a credential the server does not hold still answers `401` "Passkey sign-in failed", now with the code `PASSKEY_UNKNOWN`. `WebAuthnService` has a new required member, `relyingParty`, so an implementation of your own must add it. The SQL schemas gain `auth_webauthn_credential_prf` (`./sql`) and a nullable `prf_enabled` column (effect-auth-orm): run `migrate`.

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

- 771f991: Passkeys over HTTP. `Http.make` serves `POST /passkey-registrations`, `GET`/`POST /passkeys`, `PATCH`/`DELETE /passkeys/:id` and `POST /passkey-sign-ins` when `WebAuthnService` (and, for sign-in, the new `MultiFactor.PasskeySignInService`) is mounted, and `POST /sessions` takes a `passkey` credential. A user-verified passkey sign-in skips the second-factor gate by default (`PasskeySignInConfig.userVerifiedSkipsSecondFactor`). `POST /passkey-sign-ins` has a default per-address rate rule. The browser client gains `passkeys.{list,register,rename,delete,signIn,isConditionalMediationAvailable}`, with conditional mediation and an `AbortSignal`, a `credentials` option and `PasskeyError`; `./client/testing` adds `makeSoftAuthenticator`, `FIXTURE_ORIGIN` and a `passkeys` fixture option; `./testing`'s stores gain `memoryChallengeStore`. `WebAuthnService`'s registration challenge now carries `rp`, `user` and `timeout`, and its authentication challenge is an `AuthenticationChallenge` with `rpId`, `userVerification`, `timeout` and `allowCredentials`; the unchanged defaults are exported as `WEBAUTHN_DEFAULTS`. `AuthClientError.code` now reads the domain code the server sends in the error's `meta` (`REAUTHENTICATION_REQUIRED`, `ACCOUNT_NOT_VERIFIED`), so `isReauthenticationRequired` recognises the server's refusals. The Svelte package adds `PasskeySignInForm` and `PasskeyRegistrationForm`.
- 3e52af5: Passkeys can now be post-quantum. `WebAuthnService` offers ML-DSA-65, ML-DSA-44 and ML-DSA-87 (RFC 9964; COSE -49, -48, -50) ahead of ES256, RS256 and EdDSA wherever the runtime can verify them (Node 24.7 or later, or Cloudflare Workers with the `webcrypto_modern_algorithms` flag), and verifies them at sign-in; `postQuantum: false` turns this off. A registration may now use only an algorithm the service offered. `Cipher` gains `mlDsaPublicKeyToSpkiDer` and `supportsMlDsa`, and `SpkiAlgorithm` the ML-DSA names. The `effect` peer of every package is now `^4.2.0`, the first release with ML-DSA in `effect/crypto`.
- 2d44c44: Add step-up re-authentication. Every sign-in now records its method in the session's `authenticationMethods` attribute, and the new `ReauthenticationService.reauthenticate` (`POST /reauthentications`, `client.reauthenticate`) lets a signed-in user prove who they are again with a password, a TOTP code, an emailed sign-in code or (service-level) a passkey, stamping `authenticatedAt` on the session. `Reauthentication.isRecent`, `requireRecent` and `guardRecentSession` read that proof, five minutes by default (`ReauthenticationMaxAge`).
  
  Passkey registration and removal, API-key creation, OAuth account linking and unlinking, and signing out other sessions (`DELETE /sessions/:id` of another session, `DELETE /sessions?filter[current]=false`) now need a session that proved its holder within that window, else `ReauthenticationRequiredError` (`403 REAUTHENTICATION_REQUIRED`). The existing recent-sign-in checks (`POST /api-keys`, `DELETE /identifiers/:id`, a passwordless email change or password set) accept a re-authentication too. `AuthClientError` carries the server's `code`, and `isReauthenticationRequired(error)` recognises the refusal. The Svelte package adds `ReauthenticateForm`.

### Patch Changes

- 981dcea: Every bundled form is now `method="post"`, so a submit before hydration (or after a script error) no longer puts the email and password in the URL.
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

## 0.3.3

### Patch Changes

- Updated dependencies [57fa0fd]
- Updated dependencies [36735ea]
  - @thomasfosterau/effect-auth@0.12.0

## 0.3.2

### Patch Changes

- Updated dependencies [28615db]
- Updated dependencies [76a2188]
  - @thomasfosterau/effect-auth@0.11.0

## 0.3.1

### Patch Changes

- Updated dependencies [4ce6b39]
  - @thomasfosterau/effect-auth@0.10.0

## 0.3.0

### Minor Changes

- d3afdec: `CaptchaPlugin` checks what a token was minted for, not only `success: true`: new options `expectedHostname` (one or several), `expectedAction` (one, or one per endpoint) and `minScore` (0 to 1), and `recaptchaVersion: 2 | 3`. reCAPTCHA v3 answers `success: true` for every genuine token, bots included, so `recaptchaVersion: 3` without `minScore` makes the layer build die with the new `CaptchaConfigError`, and a token carrying a `score` that no `minScore` judges is refused. The siteverify answer is decoded with `Schema`, and the client address goes along as `remoteip` when the request has one.
  
  `PasswordResetService.requestPasswordReset(email, options?)` fires `beforeSendCode` (`method: "password-reset"`, the new `SendCodeMethod`) with `options.captchaToken`, before the address is looked up, so `CaptchaPlugin`'s `"sendCode"` endpoint now guards password-reset requests too. `POST /password-resets` takes an optional `captchaToken` attribute and answers `400` when the captcha refuses, and the client's `passwordResetRequest` takes `captchaToken`. With the default endpoints, a client that sends no token on a password-reset request is now refused: pass one, or leave `"sendCode"` out of `endpoints`.
  
  `PasswordResetRequestForm` takes the `captchaToken` getter `MagicLinkForm` and `EmailOtpForm` take, and sends its token with the request.
- 67435fc: **Breaking:** the browser client, the session Atoms, the ladder and the Svelte binding answer "nothing" with `Option`.
  
  - `./client`: `getSession()` resolves `Option<SessionWithUserView>` (`None` on a `401`). `AuthClientOptions` and the send payloads spell their optional members `readonly x?: T`. The client now imports `effect/Option` at runtime, its only Effect module.
  - `./client/atoms`: `SessionResult` is an `AsyncResult<Option<SessionWithUserView>, AuthClientError>`; `data` and `error` (on the Atoms and on `SessionState` / `SessionListState`) are `Option`s. The cross-tab message carries no `data` key when signed out.
  - `./ladder`: `hasAtLeast` takes the holder as `Option<RungHolder>` (`Option.none()` is anonymous). The module imports `effect/Option`, and nothing else.
  - `effect-auth-svelte`: `$session.data` and `$sessions.data` are `Option`s, so templates unwrap them (`Option.isSome($session.data)`). `effect` is now a runtime peer (`effect/Option`). A form's `captchaToken` prop returns `Option<string>`, and its optional props are `readonly x?: T`.
- 8feb236: `SignInForm` and `EmailOtpForm` no longer call `onSuccess` when the server answers with a second-factor challenge (`202`), so `onSuccess={() => goto("/app")}` never navigates without a session. The challenge goes to the new `onSecondFactor` prop; the `SecondFactorChallenge` type is exported.

### Patch Changes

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

## 0.2.5

### Patch Changes

- Updated dependencies [f3e1da7]
- Updated dependencies [7635b1e]
- Updated dependencies [3fa7b9a]
- Updated dependencies [7d4de4b]
  - @thomasfosterau/effect-auth@0.8.0

## 0.2.4

### Patch Changes

- Updated dependencies [db2a726]
- Updated dependencies [93a9153]
  - @thomasfosterau/effect-auth@0.7.0

## 0.2.3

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

## 0.2.2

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

- 7f3ab3d: The client session is now an `effect/reactivity` Atom graph (#206). **Breaking.**
  
  `@thomasfosterau/effect-auth`: the new `./client/atoms` subpath's `makeSessionAtoms(client, options?)` exposes the session read (`result`, an `AsyncResult`), its derived states (`state`, `data`, `isSignedIn`, `isPending`, `error`) and the signed-in user's session list (`sessions`, `sessionsState`) as Atoms, read through the application's own `AtomRegistry`. The semantics of the old store carry over: the read is lazy and starts pending, a `401` is `data: null`, a transient failure keeps the last session and sets `error`, a superseded refetch never lands, and session-changing calls refetch only while the session is observed, now resolving once that refetch has settled. A session change reaches every Atom that reads the session through the graph. `./client` itself still imports nothing at runtime: it drops its session store and instead announces session-changing calls through `client.onSessionChange(listener)` and `client.invalidateSession()`.
  
  `@thomasfosterau/effect-auth-svelte`: the stores are now adapters over those Atoms. `atomStore(registry, atom)` turns any Atom into a readable store; `sessionStore` and `listSessionsStore` take `(registry, atoms)`. `effect` is a new peer dependency, used for its types only. The form components are unchanged.
  
  Migration:
  
  - `client.session.subscribe(listener)` / `client.session.get()` → `const auth = makeSessionAtoms(client)` once, then `registry.subscribe(auth.state, listener, { immediate: true })` / `registry.get(auth.state)`. `SessionState` keeps its `{ data, isPending, error }` shape and moves to `./client/atoms`.
  - `client.session.refetch()` → `registry.refresh(auth.result)`, or `await client.invalidateSession()` to wait for it.
  - `createAuthClient({ refresh })` → `makeSessionAtoms(client, { refresh })`; `RefreshOptions` moves to `./client/atoms`.
  - `AuthClientPluginContext.session` is gone; `mutating` notifies the session observers instead.
  - Svelte: `sessionStore(client)` → `sessionStore(registry, auth)`, `listSessionsStore(client)` → `listSessionsStore(registry, auth)`. The session list now follows the session (empty, with no request, while signed out) and keeps its last data through a failed read.
  
  Server-side hydration of the session Atoms is not part of this release.
- 32ebf2d: `MagicLinkForm` and `EmailOtpForm` take a `captchaToken` getter (`SendCaptchaProps`), read when the form submits and sent with the code or link request (#698). Released together with the core's captcha on sends (#678), which `CaptchaPlugin` turns on by default: pass `captchaToken={() => widgetToken}` when the server's `CaptchaPlugin` guards sends.

### Patch Changes

- 9b63f86: **Security hardening (#631):** every adapter now depends on `@thomasfosterau/effect-auth` through a caret range (`^0.x.y`) instead of an exact pin. A consumer who upgrades the core within a minor (say, for a security patch) gets one copy of it, and no adapter keeps running a nested, unpatched core of its own. Under 0.x a caret range covers one minor, so the adapters are released with every core minor.
  
  **effect-auth-drizzle (#635):** the `drizzle-orm` peer range is bounded to the tested lines, `>=0.44.0 <0.46.0 || >=1.0.0-rc.5 <2`, and a new drizzle minor joins it once CI has run against it. The unused optional `@types/pg` peer is dropped.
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

- cc67083: Framework packages, form components, and adapter reworks.
  
  - The Svelte binding moved out of the client into its own package, `@thomasfosterau/effect-auth-svelte`, authored as Svelte 5 runes `.svelte` components, with six out-of-the-box headless form components: `SignInForm`, `SignUpForm`, `PasswordResetRequestForm`, `PasswordResetConfirmForm`, `MagicLinkForm`, `EmailOtpForm`. The client package no longer has `./react`, `./svelte`, `./vue`, or `./types` subpaths; wire types come from the core package's `Http` namespace, and the client's `emailOTP`/`phoneOTP` sections are now `emailOtp`/`phoneOtp`.
  - `@thomasfosterau/effect-auth-drizzle` supports PostgreSQL, SQLite, and MySQL through per-dialect table modules (`Pg`, `Sqlite`, `MySql`) over a structural database seam, and its store modules are namespaced with `make`/`layer` exports (`SessionStore.make`, `UserStore.layer`, `Requests.layer`, ...).
  - `@thomasfosterau/effect-auth-alchemy-cloudflare` was rebuilt: the bespoke D1 wrapper and hand-rolled stores are gone; a D1-backed `SqlClient` now drives the shared `@thomasfosterau/effect-auth/sql` stores, and the `AuthSchema` resource runs through the real Alchemy engine.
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
- c1b0737: The binding now depends on `@thomasfosterau/effect-auth` for its `/client` subpath instead of on `@thomasfosterau/effect-auth-client`, which merged into the core. Install `@thomasfosterau/effect-auth` and import `createAuthClient` from `@thomasfosterau/effect-auth/client`.

### Patch Changes

- 02df078: Publish from the library tooling standard (#222). Every package now takes its dependency versions
  from the workspace's strict pnpm catalog and its published peer ranges from `catalog:peers`, so the
  ranges consumers see are declared once; the published ranges themselves are unchanged. Releases are
  published by `pnpm publish` through npm OIDC trusted publishing (provenance is left to npm, never forced). The packages' `build` / `test` / `typecheck` scripts moved into Vite+ tasks
  (`build`, `test:unit`, `check`), so the published manifests no longer carry them.
- 5ab875a: The package manifest sets `repository.directory`, as the other effect-auth packages already do, so npm resolves the README's relative links against the package's own directory rather than the repository root, and they no longer 404 on npmjs.com (#265).
- fed9d0c: Doc comments name `@thomasfosterau/effect-auth-svelte` as the one framework binding: the React, Vue and Solid bindings were removed before their first release. No API change.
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
