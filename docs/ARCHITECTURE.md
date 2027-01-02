# Effect Auth Architecture

## Overview

Effect Auth is a generic, type-safe authentication and authorization library for [Effect](https://effect.website/) v4, following best practices from Lucia, the Copenhagen Book, Oslo, and BetterAuth.

The settled API conventions — naming, export shapes, store contracts, error taxonomy — are recorded with rationale in [DESIGN.md](./DESIGN.md). This document describes how the pieces fit together today.

## Core Principles

1. **Services & Layers**: every feature is an Effect `Context.Service` provided
   by a Layer — access with `yield* Auth.X`, provide with `Auth.X.layer(config)`.
2. **Type-Safe**: schema'd domain models and precise tagged-error unions.
3. **Composable**: features are independent layers; provide only what you use.
4. **Storage-Agnostic**: bring your own store implementations (or use
   the core's `./sql` subpath, the Alchemy packages that wire it to D1 or
   Postgres (`@thomasfosterau/effect-auth-alchemy-cloudflare`,
   `@thomasfosterau/effect-auth-alchemy-postgres`), effect-auth-drizzle, or
   the built-in KeyValueStore layers).
5. **Secure by Default**: timing-safe comparisons, high-entropy tokens,
   HttpOnly/Secure cookies, trusted-origin CSRF checks, anti-enumeration
   responses.
6. **Minimal dependencies**: the core library depends on `effect` only (plus
   `node:crypto` for scrypt, which it doesn't cover — see Dependencies
   below). A subpath that needs a third-party library takes it as an optional
   peer (`./saml`'s `@node-saml/node-saml`, `./http`'s effect-jsonapi, `./bcrypt`'s
   `@thomasfosterau/bcrypt`); any
   other dependency lives in a companion package ([ADR-0022](adr/0022-package-boundaries.md)).

## The service pattern

Each core module ships a class-style `Context.Service`, plus a module-scoped
low-level constructor:

```ts
// 1. The service class — tag, name, and canonical layer in one. No separate
//    `*Shape` interface: implementors reference `typeof SessionService.Service`.
export class SessionService extends Context.Service<
  SessionService,
  { readonly createSession: (...) => Effect<...>; ... }
>()("@effect-auth/SessionService") {
  static readonly make = make;
  static readonly layer = (config: Types.SessionConfig) =>
    Layer.effect(SessionService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}

// 2. The module-scoped constructor, for embedding in custom layers. Stores,
//    Hooks, and SecureRandom are resolved once here — methods on the returned
//    object carry only the error channel (R = never).
export const make = (config: Types.SessionConfig) =>
  Effect.gen(function* () {
    const sessionStore = yield* SessionStore;
    const userStore = yield* UserStore;
    const hooks = yield* Hooks;
    const crypto = yield* SecureRandom.SecureRandom;
    return { createSession: Effect.fn("SessionService.createSession")((...) => ...), ... };
  });
```

Canonical usage:

```ts
import { Effect, Layer } from "effect";
import * as Auth from "@thomasfosterau/effect-auth";

const program = Effect.gen(function* () {
  const sessions = yield* Auth.SessionService.SessionService;
  const { token } = yield* sessions.createSession(userId);
  return yield* sessions.validateSession(token);
});

const layer = Auth.SessionService.SessionService.layer(sessionConfig).pipe(
  Layer.provideMerge(
    Layer.mergeAll(
      Layer.succeed(Auth.SessionStore.SessionStore)(sessionStore),
      Layer.succeed(Auth.UserStore.UserStore)(userStore),
      Auth.Hooks.Hooks.Default,
    ),
  ),
);

await Effect.runPromise(Effect.provide(program, layer));
```

- `X` is both the value you `yield*` and the tag you provide with
  `Layer.succeed(Auth.X)(impl)`. There is no separate `XShape` interface — an
  implementation's type is `typeof X.Service` (`const store: typeof
  Auth.SessionStore.SessionStore.Service = {...}`).
- Store/hook/session dependencies are resolved **once, at Layer construction**
  (`Auth.X.layer(config)`), not threaded through every method call — method
  signatures on the returned service carry only the error channel (`R =
  never`). Callers wire store layers into the service layer instead of
  providing stores per call.
- `SessionService.layer` composes `PlatformCrypto.layer` (the default
  `SecureRandom.SecureRandom` and `Digest.Digest` implementations from
  `effect/crypto`, over Web Crypto) internally, so consumers don't provide
  them themselves unless they want to override them.
- Constructors are module-scoped `make`/`layer` exports, not
  `makeFooService`/`FooServiceLayer` — disambiguate with a namespace import
  (`EmailPassword.make(config)`) when working inside the package; `X.layer`
  covers the common case from the public API.

## Module map (`src/`)

The package root (`src/`) holds the core spine plus the non-clustered
feature modules; related modules are grouped into lowercase cluster
directories, each with its own `index.ts` barrel. The root barrel follows
Effect's layout: every public module is a PascalCase namespace
(`Auth.SessionService.SessionService`, `Auth.Policy.permit`), and each is also
its own PascalCase subpath (`effect-auth/SessionService`, `effect-auth/Email`
for a cluster). Nothing is re-exported flat, so no two modules' member names
can collide (`Auth.Types.Session` is the record, and no module is called
`Session`).

- **Foundations** (root): `Types.ts` (schema'd `User`, `Session`,
  `SessionConfig`, …), `Errors.ts` (shared tagged errors), `Hooks.ts`
  (hooks/plugin system), `TokenHash.ts`, `Cipher.ts`, `Identifier.ts`,
  `Messages.ts`, `PlatformCrypto.ts` (default `SecureRandom` / `Digest` layer),
  `Observability.ts`.
- **Session management** (root — the spine nearly every feature module
  depends on, so it is not a cluster): `SessionService.ts`, `SessionStore.ts`,
  `UserStore.ts`, `TrustedDevice.ts`, plus `SessionContext.ts`,
  `SessionResolution.ts` and `SessionCookies.ts` (app-edge session resolution
  and cookie naming).
- **`email/` cluster**: `EmailAddress.ts`, `EmailOtp.ts`, `EmailPassword.ts`,
  `EmailVerification.ts`.
- **`password/` cluster**: `Password.ts` (the PBKDF2 hasher over `effect/crypto`'s `Kdf`,
  multi-algorithm verifier), `PasswordReset.ts`, `HaveIBeenPwned.ts`. Argon2id
  is `Argon2.ts`, over `effect/crypto`'s `Kdf`; the separate `effect-auth-argon2`
  package covers runtimes whose `Kdf` has no Argon2id, Workers among them.
- **Authorization** (root — a first-class feature, not a cluster): the
  policy kernel `Entity.ts` / `Condition.ts` / `Policy.ts` /
  `AuthorizationModel.ts` / `PolicyStore.ts`,
  the `Authorizer.ts` shell, `PolicyEvaluator.ts` (the seam that lets another
  engine, such as `effect-auth-cedar`'s, decide its declarative policies), `System.ts` (non-human principals: the reserved
  `System` entity type, provided and granted explicitly, [ADR 0019](adr/0019-system-principals.md)),
  `Protected.ts` (schema-embedded field guards),
  `OrganizationEntities.ts` (the organization → entity-graph bridge), and
  `Rbac.ts` + `Permission.ts` (RBAC authoring sugar and the
  `"resource:action"` vocabulary it is written in), and `Ladder.ts` (an ordered
  role ladder with named capability axes — import-free, also published as the
  `./Ladder` subpath for browser UX gates; `Policy.roleAtLeast` compiles an
  axis into a declarative policy), and `Guard.ts` (the zero-IO gates,
  predicates and capability hooks over an application-declared viewer — the
  kernel's fast path over a slice built from facts the caller holds; defines
  `Unauthorized` / `Forbidden`), and `OwnedAccess.ts` (owned-material reads:
  four-state visibility narrowed by the draft and moderation axes, the
  fail-closed `IsFollower` and `IsMember` seams, the per-row `canView` and the
  per-request `readScope` — rendered as SQL by `effect-auth-drizzle`'s
  `ownedListFilter`), and `ReferenceAccess.ts` (ownerless reference rows on the
  same axis, read by a followers-of account and its followers or a group's
  members, with the owned read scope's shape), and `Cacheability.ts` (the two
  viewer-less-cache questions — may this representation be served to anyone,
  and must this viewer bypass the cache for freshness — plus the
  `private, no-store` rule). Route-level gating lives in
  `http/AuthorizationMiddleware.ts`.

  **There is one authorization model** ([ADR 0018](adr/0018-one-authorization-kernel.md)).
  The kernel is it; everything else is a projection of, or a way of authoring
  for, that kernel — `Protected.ts` is its data-boundary projection, a read
  scope is its set-shaped projection, and `Rbac.ts` compiles a flat
  role/permission configuration into `DeclarativePolicy` values plus the
  principal → role entity fragment. No module evaluates authorization
  independently of `Policy.decide`. (`Ladder.hasAtLeast` is the comparison a
  ladder condition is compiled from, exported for UX gates and per-viewer
  `meta`; a test pins it to the kernel's answer, and it is never the gate.)

- **`oauth/` cluster**: `OAuth.ts` (providers + PKCE), `Scope.ts`.
- **`plugins/` cluster**: `AccountLockout.ts`, `Audit.ts`, `Captcha.ts`,
  `IPRateLimit.ts`, `LastLoginMethod.ts`, `NormalizeEmail.ts`, `RateLimit.ts`
  — first-party Hooks plugins (exported values keep the `*Plugin` suffix,
  e.g. `AuditPlugin`, even though the file names dropped it).
- **`http/` cluster** (the `./http` subpath only; not on the root barrel): `HttpApiSchema.ts`
  (wire schemas + HTTP error types), `HttpApi.ts` (the typed `AuthApi`
  contract), `groups/` (the handlers, one module per resource
  family), `HttpServer.ts` (the mountable web handler over them),
  `HttpClient.ts` (typed Effect client derived from the contract),
  `HttpMiddleware.ts` (`AuthMiddleware`/`OptionalAuthMiddleware` for
  consumer apps), plus `SessionCookieCache.ts` (signed session-data cookie,
  re-exported here from its root file).
- **`client/`** (the `./client` subpaths only): `Client.ts` (`./client`), the
  browser client over the HTTP contract (plain `fetch`, `effect/Option` as its
  one runtime import and type-only imports from `http/`, so nothing
  server-side and no other Effect module reaches the bundle), which holds no session
  state and announces session-changing calls through `onSessionChange`;
  `SessionAtoms.ts` (`./client/atoms`), the session as `effect/reactivity`
  Atoms over the client, the one client module that imports `effect` at
  runtime; and `testing/fixture.ts` (`./client/testing`, an in-memory
  server and a cookie-jar `fetch`).
- **`sql/`** (the `./sql` subpath only): `Stores.ts` (every store it covers
  over `effect/sql`'s `SqlClient`, for SQLite, D1 and PostgreSQL), `Schema.ts`
  (the `auth_*` DDL, `migrate`, `authTableNames`), `ReadScope.ts` (a read
  scope as a SQL `WHERE`).
- **`saml/`** (the `./saml` subpath only; Node-only): `Verifier.ts`, the
  `SamlVerifier` over the optional peer `@node-saml/node-saml`.
- **`multifactor/` cluster** (also the `Auth.MultiFactor` namespace):
  `MultiFactor.ts` (TOTP + backup codes, integrating into every sign-in
  method via the `SecondFactorGate` seam), `OtpSecondFactor.ts` (OTP-based
  alternative second-factor gate), `WebAuthn.ts` (passkeys, merged from
  `WebAuthnService.ts`), `Otp.ts` (RFC 6238/4226 TOTP/HOTP primitives).
- **Sign-in methods** (root, not yet clustered): `Username.ts`,
  `MagicLink.ts`, `PhoneOtp.ts`, `Anonymous.ts`, `Sso.ts` (OIDC and
  SAML relying party; `SsoLogout.ts`, internal, is its logout half over
  `SsoSession.ts`'s store), `FedCm.ts` and `GoogleOneTap.ts` (both
  over `FedCmSignIn.ts`, internal), `DeviceAuthorization.ts` (RFC 8628),
  `CloudflareAccess.ts` (verifies the identity Cloudflare Access forwards;
  no sign-in or session of its own).
- **The standard stack** (root): `Services.ts` (`layer`: every service the
  HTTP handler requires, in one layer; it composes the others' own layers
  and holds no logic beyond the links in its emails).
- **Account lifecycle** (root): `AuthLifecycle.ts` (sign-up/sign-in
  orchestration), `AccountManagement.ts` (email change / account deletion),
  `UserPurge.ts` (internal: the one purge every user deletion runs, each
  user-keyed store's per-user delete from `UserCredentials.ts`, the
  address-keyed magic links and codes, then sessions, identifiers and the user
  row last; `FirstProof.ts` sweeps a subset of the same stores),
  `AccountDeletion.ts` (the tag `UserService.deleteUser` delegates to; its
  layer is `AccountManagement.ts`'s `accountDeletionLayer`).
- **Platform features** (root): `Organization.ts` (over `organization/`, a service and a store per concern), `Admin.ts`, `ApiKey.ts`,
  `Jwt.ts` (ES256, ES384, PS256, RS256 or EdDSA + JWKS over `effect/jose`, signed through `Signer.ts`, a KMS or HSM seam), `OidcProvider.ts` (act as an OIDC identity
  provider), `RateLimit.ts`/`RateLimitPersistence.ts`, `ClientIP.ts`,
  `OneTimeToken.ts`, `Scim.ts` (SCIM 2.0, see
  [guides/scim.md](guides/scim.md)), `sharedsignals/` (CAEP and RISC events in and out, see
  [guides/shared-signals.md](guides/shared-signals.md)), `digitalcredentials/` (wallet credentials
  presented as mdoc or SD-JWT VC, see [guides/digital-credentials.md](guides/digital-credentials.md)),
  `identityverification/` (document checks by Stripe Identity or Persona, see
  [guides/identity-verification.md](guides/identity-verification.md)), `Saml.ts` (the `SamlVerifier` seam that
  the `./saml` subpath implements), `Delivery.ts` (the `EmailSender` /
  `SmsSender` seams the delivery adapters implement), `DeliveryScheduler.ts`
  (the host seam that runs the sends of the flows that hide whether an
  account exists off the response path).
- **`domain/` cluster** (also the `Auth.Domain` namespace): users,
  organizations, memberships, API keys and policies as effect-domain
  aggregates, one module per entity; `Records.ts` (the lookup-and-erase port
  beside effect-domain's `Repository`), `Stores.ts` (the store contracts over
  the aggregates) and `OwnedMaterial.ts` (owned access as a trait).
- **Storage helpers** (root): `KeyValueStores.ts` — layers implementing the
  ephemeral stores (OAuth state, WebAuthn challenges, rate limits,
  tokens/OTPs, pending multi-factor) over `effect/persistence`
  `KeyValueStore` (in-memory, file system, Redis, …).

Every module and cluster namespace except `http` is re-exported from the
package root (`Auth.Email`, `Auth.OAuth`, `Auth.Password`, `Auth.Plugins`,
`Auth.MultiFactor`, `Auth.SessionService`, …), so `import * as Auth from
"@thomasfosterau/effect-auth"` reaches the whole headless surface; the
per-module subpaths (`effect-auth/Email`, `/SessionService`, `/Policy`, …)
exist for consumers who want a narrower import. The HTTP tier is published only as the
`effect-auth/http` subpath, so the root import's module graph never
reaches `effect/http-api`; `ModuleGraph.test.ts` holds that line. The same
goes for `effect-auth/client`, `effect-auth/client/atoms`,
`effect-auth/client/testing`,
`effect-auth/sql`, `effect-auth/saml` and `effect-auth/bcrypt`: subpaths only,
never reached from the root, so the root graph loads none of `effect/sql`,
`@node-saml/node-saml` and `@thomasfosterau/bcrypt` (`ModuleGraph.test.ts`
checks them).

`effect-auth/testing` is the one subpath with no root namespace: server-side
test helpers (`runAs`, `runAsViewer`, over `SessionContext`), kept off the
root barrel so a production import never loads them. `ModuleGraph.test.ts`
checks that the root does not reach it and that it does not reach the HTTP
tier.

## Stores

Users persist state by implementing plain store interfaces (DESIGN.md D3):

- Stores are **dumb persistence**: lookups return `Option<X>` when a row may legitimately be absent; services convert misses into typed domain errors.
- The store error channel is `AuthError` (infrastructure failure only).
- Vocabulary: `create`, `get`, `getBy<Key>`, `list()`/`listBy<Key>` (arrays), `update`, `upsert`, `delete`, `deleteBy<Key>`.

## Errors

Two mechanisms, by boundary (DESIGN.md D4):

- **Domain errors** are `Schema.TaggedError` classes — shared ones in `Errors.ts` (`AuthError`, `InvalidCredentialsError`, `SessionExpiredError`, …), module-local ones (`MultiFactorError`, `OrganizationError`, …) where only one module raises them. `AuthError` means _infrastructure/unexpected_ failure; flow outcomes get specific tags. Nothing subclasses `AuthError` — errors compose in unions, keeping method signatures honest.
- **HTTP boundary errors** are `Schema.TaggedError` classes in `HttpApiSchema.ts` with fixed status codes (400/401/403/404/409/429/500). Handlers in `http/groups/` map domain errors to these per endpoint; `RateLimitError` is always 429, `AuthError` is always 500, and typed flow errors carry the specific statuses (e.g. `EmailInUseError` → 409).

## HTTP protocol

- `HttpApi.ts` defines the full contract with `effect/http-api`. Every group this library designs is a JSON:API resource group over effect-jsonapi (`sessions`, `users`, `identifiers`, `second-factor-challenges`, `otp-challenges`, `email-verifications`, `password-resets`, `google-one-tap-nonces`, `fedcm-sign-ins`, `email-changes`, `account-deletions`, `multi-factor-enrollments`, `backup-code-sets`, `device-sessions`, `organizations`, `organization-members`, `invitations`, `organization-domains`, `organization-roles`, `teams`, `team-members`, `admin-users`, `user-bans`, `impersonations`, `api-keys`, `oauth-clients`, `sso-providers`, `sso-authorizations`, `tokens`, `device-authorizations`). The `auth` group is the RFC tier ([ADR-0024](adr/0024-json-api-http-tier.md)): it keeps the externally specified endpoints in the wire formats their specifications fix (RFC 8628 `/device/code` and `/device/token`, the OIDC / SAML SSO callbacks and SP metadata, the JWKS, and the OIDC provider's OAuth 2.0 / OIDC / RFC 7591 / RFC 8414 endpoints), with camelCase operationIds; SCIM is its own group under `/scim/v2`. OpenAPI 3.1 (`Http.getOpenApiSpec()`) and a Scalar reference UI can be served from the same contract (`Http.make({ docs: true })`).
- **404-until-configured**: optional features resolve their service with `Effect.serviceOption`; when the layer isn't provided the endpoint fails `NotFound` — a server only exposes what it configures.
- **Cookies**: HttpOnly, SameSite, `Secure` by default; optional HMAC-signed session-data cache cookie to skip store reads; multi-session and last-login-method helper cookies.
- **CSRF**: a gate runs before any handler. `Sec-Fetch-Site` decides first (`same-origin` passes; `same-site` and `cross-site` need a trusted `Origin`; `none` is refused), then `Origin` must match the request origin or the configured `trustedOrigins`, then `Referer`; a write with none of the three passes only without a session cookie (curl, bearer and API-key callers). `csrf: { fetchMetadata: "report" }` logs instead of refusing, for a rollout ([SECURITY.md](SECURITY.md#the-csrf-check-reads-fetch-metadata-first)). The protocol endpoints that cross-site callers post to by design and that carry their own proof are exempt: `POST /oauth2/token`, `POST /oauth2/revoke`, `POST /register`, the FedCM assertion and disconnect endpoints (which answer only a browser's own request) and the SAML ACS, which instead requires the pre-login cookie (`SameSite=None`) that `POST /sso-authorizations` sets.
- **Clients**: `HttpClient.ts` derives a full-parity Effect client from the contract (`client.auth.<operationId>`).

## Security Considerations

### Password Security

- PBKDF2-SHA256 with 600,000 iterations (OWASP) by default; scrypt as an opt-in Node-only verifier (`./scrypt`, `password/Scrypt.ts`); bcrypt as an opt-in verifier for imported hashes (`./bcrypt`, `password/Bcrypt.ts`); Argon2id in core over `effect/crypto`'s `Kdf` (`NodeCrypto.layerKdf`: Node.js 24.7+, Bun 1.4+), and on Workers via `@thomasfosterau/effect-auth-argon2` (WASM: the RustCrypto `argon2` crate as built by `@thomasfosterau/argon2`, compiled at module scope so it runs on Workers); a multi-algorithm verifier supports migration between algorithms.
- Random salt per password; timing-safe comparison; plaintext never stored.

### Session Security

- 256-bit cryptographically secure session tokens, stored as their SHA-256 digest; active + idle timeouts; automatic renewal; whole-user invalidation; optional signed session-data cookie with a short TTL.
- The raw session token reaches the client only in the `HttpOnly` session cookie and, in opt-in bearer mode, the `set-auth-token` response header. Every session the services answer (`Session.id`) and every response body names a session by its stored id, the token's SHA-256 digest, which is not a credential. `SessionService.createSession` returns `{ session, token }`, and each sign-in result carries `token` beside `session`; nothing overloads `Session.id` with the token, so a session record is safe to log, cache, broadcast between tabs or serialize into a server-rendered page.

### Token & Challenge Security

- All bearer tokens — magic-link tokens, email-verification tokens, password-reset tokens, device authorization codes, API keys, and OIDC codes/tokens — are stored as SHA-256 digests (via the shared `hashToken` primitive in `TokenHash.ts`). Only the raw token is delivered to the user; the digest is the store key. OTPs follow the same pattern.
- Lookups and comparisons use constant-time equality (`constantTimeHashEqual`) to prevent timing side-channels.
- All token flows are single-use with expiry; anti-enumeration responses on send/request endpoints.
- WebAuthn: 256-bit challenges with expiry, each bound to the ceremony it was issued for (and a registration challenge to its user); origin, RP ID and same-origin verification; user verification enforced when `userVerification: "required"`; the attested credential id stored, never one already registered; counter-based replay protection (ES256 on P-256, RS256, EdDSA).

### Authorization Security

- Explicit permission checks, role-based access control (RBAC) with hierarchy, OAuth-style scopes; policies fail closed.
- Authority-bearing user attributes are written only through privileged doors. `UserService.updateUserAttributes` refuses `UserServiceConfig.serverOnlyAttributes` (default `["role"]`) and, whatever the config, `SIGN_UP_PROTECTED_ATTRIBUTES`, which `AdminService`, `ScimService` and `AnonymousService` write through the store; `EmailPasswordService.signUp` and `AuthLifecycleService.signUp` never store those, the ban keys, the SCIM keys or `isAnonymous` from their input (`SIGN_UP_PROTECTED_ATTRIBUTES`); and `POST /users` keeps only the attribute keys `Http.make`'s `signUpAttributes` allows (default none), within `SIGN_UP_ATTRIBUTES_MAX_BYTES`.

### Timing and enumeration

- Password verification is timing-safe inside the hasher. Sign-in does constant work: a decoy hash is computed from the active `PasswordHasher` on the first sign-in and cached, and every attempt verifies against either the stored hash or the decoy, so response time doesn't reveal whether an account exists.
- Session ids are stored as SHA-256 digests and looked up by digest, so the raw id never reaches the store; OTP and OIDC secrets are compared with `constantTimeHashEqual`.
- Anti-enumeration is a deliberate default, with known costs and gaps: see [DESIGN.md → D14](DESIGN.md#d14-anti-enumeration-by-default).

### What the library provides, and what the application must

If you mount the included HTTP API, cookie flags (`HttpOnly`, `Secure`, `SameSite`), trusted-origin CSRF checks and per-address rate limits on every sensitive endpoint (`ipRateLimit`, `defaultEndpointRules`) are on by default. The rate limits need a `RateLimiter` in `services` and a client address source (`trustedProxy`), and `Http.make` refuses to start without them unless it is given `ipRateLimit: false`. A deployment overrides one endpoint's default by putting its own rule ahead of `defaultEndpointRules`. The rules match the endpoint the router matched, so no spelling of a path escapes them. The send cooldowns (`resendCooldown`) on the email and phone OTPs, the magic link and the email-verification resend are on by default at 60 s. Account lockout (`AccountLockoutPlugin`), the per-address plugin limits (`IPRateLimitPlugin`) and captcha are opt-in: compose them when you want them. If you use only the headless core, all of it is yours to implement. Either way the application provides secure store implementations (parameterised queries, encrypted connections) and serves over HTTPS.

One root secret (`AUTH_SECRET`, at least 32 bytes, `RootSecret.ts`) keys everything that needs a server-side key: HKDF-SHA256 derives one key per purpose (the OTP and backup-code pepper, the PKCE verifier, and the encryption keys for TOTP secrets, OAuth provider tokens and JWT private keys). OTPs and backup codes are stored as HMAC-SHA256 under the pepper; the three secrets are always sealed with AES-256-GCM, with the purpose and row as associated data. `AUTH_SECRET_PREVIOUS` lists the secrets a rotation replaced: values written under them still open and match, and nothing new is written under them ([SECURITY.md](SECURITY.md#rotating-the-root-secret-and-the-jwt-signing-key)). `JWT_ENCRYPT_PRIVATE_KEY_SECRET`, `OAUTH_ENCRYPT_TOKENS_SECRET` and `TWO_FACTOR_ENCRYPT_SECRET` override one purpose's key. A variable that is set but empty fails `jwtServiceConfig` / `oauthServiceOptionsConfig` / `multiFactorConfig` at startup with a `ConfigError`. A whitespace-only value counts as empty. Known limitation: an empty secret set together with a sibling variable sharing its prefix (for example `TWO_FACTOR_ENCRYPT_SECRET=""` plus `TWO_FACTOR_ENCRYPT_SECRET_FILE=...`) reads as unset. Rows written before the root secret stay readable (plaintext, or the override's earlier ciphertext) until they are rewritten; `RootSecret.layer`'s `allowLegacyPlaintext: false` refuses the plaintext ones, for a deployment that holds none. Lifetime options (`expiresIn`, `maxAge`, the TTLs) are checked when each service's layer is built: one that is not a finite, positive number of milliseconds makes the build die with `LifetimeConfigError`, so a `NaN` from an unset variable cannot make tokens permanent.

The HTTP tier answers JSON and sets no browser security headers; the pages users sign in on are the application's, and so are these:

- **HSTS** (`Strict-Transport-Security: max-age=63072000; includeSubDomains`) on every response of the origin that holds the session cookie, so a downgraded first request cannot strip the `Secure` cookie's protection.
- **`Content-Security-Policy: frame-ancestors 'none'`** (or `X-Frame-Options: DENY` for older browsers) and **`X-Content-Type-Options: nosniff`** on the sign-in, sign-up, consent, device-verification and account-settings pages, so they cannot be framed for clickjacking.
- **No wildcard CORS with credentials on the auth routes.** The trusted-origin check refuses a cross-origin write, but a CORS layer in front that reflects any `Origin` with `Access-Control-Allow-Credentials: true` lets another site read the answers (the current session, a fresh API key). List the origins that may call the auth routes, and keep them in step with `trustedOrigins`.
- **Links built from a configured origin.** Password-reset, magic-link, verification and invitation senders receive a token, not a URL. Build the link from the application's configured origin, never from the request's `Host` or `X-Forwarded-Host`, which an attacker can set to receive the victim's token ([sign-in methods → Delivery](guides/sign-in-methods.md#delivery)).

### Fail-open vs fail-closed session resolution

An app that resolves the session at its own edge — a SvelteKit `hooks.server.ts`, a Worker
calling an auth service binding — has to decide what a **fault** means. Not "no session": a
fault. The store is down, the binding is unreachable, the call threw.

effect-auth ships both directions and defaults to neither, because the right answer depends on
a property of _your_ app that the library cannot see:

| Helper                              | Fault becomes                                | Use when                                         |
| ----------------------------------- | -------------------------------------------- | ------------------------------------------------ |
| `SessionResolution.resolve`         | a failure in the error channel               | anonymous is **not** the lower-privilege outcome |
| `SessionResolution.resolveFailOpen` | an anonymous request, reported as `degraded` | anonymous **is** the lower-privilege outcome     |

**The precondition for fail-open.** Degrading to anonymous is safe only if anonymous is
strictly less privileged than any signed-in viewer — reads are public, and every write is
separately gated server-side on the resolved viewer. Then a session-service fault costs
signed-in users their personalisation and nothing else.

It is **unsafe**, and an escalation, whenever anonymous is privileged in your app:

- A read path that is public by default and gated _down_ for some viewers (a "shadow-banned
  user sees less than a stranger" rule degrades into the stranger's view).
- A deployment where a missing session means "trusted internal caller" rather than "nobody".
- Any surface where authorization is expressed as "deny if the viewer is X" rather than
  "allow if the viewer is Y" — an absent viewer matches no deny rule.

Fail-closed is not free either: with a `SessionStore` behind a database, _any_ store fault
becomes a site-wide 500, including on routes that never touch auth. Choose deliberately.

The included HTTP tier is fail-closed: `Http.make`'s handlers and `AuthMiddleware`
answer a session-store or user-store fault with a logged 500, never a 401, and
`OptionalAuthMiddleware` does the same unless `optionalLayer` is given an `onDegraded`. The
per-endpoint IP limit refuses a request when its store errors, unless
`ipRateLimit.onStoreError` is `"fail-open"`, which logs every request it lets through.

**Fail-open must be loud.** Its failure mode is silence — an unreachable session service looks
exactly like a site where nobody happens to be signed in, and stays that way until someone
notices the sign-in rate. `resolveFailOpen` therefore takes a mandatory `onDegraded` callback,
and there is no overload that omits it. Log it, count it, alert on it. The `degraded` outcome
is also emitted on the `effect_auth_session_resolutions_total` counter and as an `auth.outcome`
span attribute, distinct from `anonymous`, precisely so a fault is distinguishable from a quiet
day.

**The cookieless skip is not a fault path.** `SessionResolution.hasSessionCredential` answers
"could this request resolve at all?" from the credential names alone; a request with no
credential is reported as `skipped` and never reaches either resolver. Keep the predicate and
the middleware's cookie name derived from one config (`SessionCookies.cookieNames`) — a
predicate that disagrees with the middleware silently signs users out.

Any design change that would weaken timing-safety, entropy, cookie flags, CSRF/trusted-origin checks, or replay protection is rejected by policy (DESIGN.md ground rules).

## Testing

- Each package's tests run with `vp test` (`vp run -r test:unit` runs them all). Each package's `tsconfig.json` excludes `*.test.ts` (it drives the declaration build), so test files are type-checked by a sibling `tsconfig.test.json` — the same config with the test exclusion dropped — which every package's `check` task runs as a second `tsc --noEmit -p tsconfig.test.json` pass.
- The Effect language service enforces idioms at typecheck time (yieldable errors, single-provide layering, requirement leakage).

## Dependencies

- **Core**: the `effect` peer and two dependencies every consumer installs: `@thomasfosterau/effect-connect`, whose email and SMS contracts `Delivery.ts` bridges to ([ADR-0025](adr/0025-delivery-through-effect-connect.md)), and `@thomasfosterau/effect-domain`, which `domain/` declares its aggregates with ([ADR-0029](adr/0029-aggregates-on-effect-domain.md)). The WebAuthn wire formats (CBOR, `clientDataJSON`, authenticator data, attestation objects, COSE public keys) are parsed in-repo by `multifactor/WebAuthnCodec.ts`. Randomness and digests go through `effect/crypto`'s `SecureRandom.SecureRandom` and `Digest.Digest` services (default implementation: `PlatformCrypto.layer`, backed by the platform Web Crypto API); JWS and JWE go through `effect/jose`; direct `node:crypto` usage is corralled into `password/Scrypt.ts` (the opt-in scrypt verifier), which takes `Buffer` from `node:buffer`, never the global. That keeps the core running on Cloudflare Workers with `nodejs_compat` from compatibility date 2023-01-01, before the flag set Node globals; `Workerd.test.ts` runs the core's crypto inside a real workerd. Native dependencies never enter core: its Argon2id hasher (`password/Argon2.ts`) derives through the `Kdf` service the application provides, and the WebAssembly Argon2id for Workers lives in `@thomasfosterau/effect-auth-argon2`.
- **Optional peers of the core**, each reached from one subpath only: `@thomasfosterau/effect-jsonapi` (`./http`, and `./client/testing` through it), `@node-saml/node-saml` (`./saml`, Node-only) and `@thomasfosterau/bcrypt` (`./bcrypt`). `effect/sql`, behind `./sql`, ships in `effect`.
- **Packages** hold the code that brings a dependency the core lacks (ADR-0022): `-drizzle` (`drizzle-orm`), `-alchemy-cloudflare` (`alchemy`, `@alchemy.run/cloudflare`), `-alchemy-postgres` (`alchemy`, `@effect/sql-pg`), `-argon2` (the Argon2 wasm of `@thomasfosterau/argon2`), `-cedar` (`@cedar-policy/cedar-wasm`) and the Svelte binding (`svelte`). `-resend` and `-twilio` (plain `fetch`) stay packages because the owner decides vendor-adapter merges case by case, and `-sveltekit` is the server side of a framework. The browser client, the SQL stores and the SAML verifier, once packages of their own, are core subpaths.

## References

- [DESIGN.md](./DESIGN.md) — the settled API decision record
- [guides/better-auth-migration.md](./guides/better-auth-migration.md) — moving an application from Better Auth to effect-auth
- [Lucia](https://lucia-auth.com/) / [Copenhagen Book](https://lucia-auth.com/copenhagen)
- [Oslo](https://github.com/pilcrowonpaper/oslo)
- [BetterAuth](https://www.better-auth.com/) — feature-surface inspiration
- [Effect](https://effect.website/)
- [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- RFC 6238 (TOTP), RFC 4226 (HOTP), RFC 8628 (Device Authorization Grant)
