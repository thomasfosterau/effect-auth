# @thomasfosterau/effect-auth

## 0.23.0

### Minor Changes

- 54d715f: Setting up an app takes one layer and, on SvelteKit, one call.
  
  - **`Auth.Services.layer`** (also `@thomasfosterau/effect-auth/Services`) holds every service `Http.make` requires: sessions, users, email and password, verification, password reset, the rate limiter and the root secret. Give it your stores and an `EmailSender`. Verification and password-reset emails carry the link to your page as `params.url`.
  - **`SvelteKit.make`** (`@thomasfosterau/effect-auth-sveltekit`) runs auth inside a SvelteKit app and answers the `handle` hook, which also serves the auth API, and the `signIn`, `signUp` and `signOut` form actions.
  - **`Preset.layerMigrated(Migrator)`** (`@thomasfosterau/effect-auth-orm`) migrates the database and provides every store over it.
  - **`@thomasfosterau/effect-auth-sveltekit` now has a required peer, `@thomasfosterau/effect-jsonapi`**, which the auth handler needs. Install it beside the package.
  - **`emailCallbacks` wires straight into the services.** `sendVerificationEmail`, `sendResetPassword` and `sendMagicLink` fail with the error their configs expect (`EmailVerificationError`, `PasswordResetError`, `MagicLinkError`), with the `AuthError` they used to fail with as its `cause`.
  - `memoryStores` in `@thomasfosterau/effect-auth/testing` includes `PasswordResetUserStore`, so a password reset works over it.
- b06f362: Update to effect-connect 0.18, `@thomasfosterau/argon2` 0.3 and effect-domain 0.2.1.
  
  - **`EmailSender.layerConnect` and `SmsSender.layerConnect` check each message before they send it.** One effect-connect refuses (a quoted local part, a line break in a rendered subject, a number not in E.164 form, an empty SMS) now fails with an `AuthError` whose `cause` is the `EmailValidationError` or `SmsValidationError`, before any request. `from` is checked the same way, and is still given as plain strings.
  - **Breaking, through effect-connect:** use its providers (`effect-connect-resend`, `effect-connect-twilio`) at a matching version. A provider's `EmailSendError` or `SmsSendError`, the `cause` of a failed send, says why in `reason`; its own `status`, `rateLimited` and `retryAfter` are gone. Read them with effect-connect's `Errors.statusOf` and `Errors.isRateLimited`.
  - **`effect-auth-argon2` gives memory back.** An expensive hash's memory returns to the runtime after the call, and nothing derived from a password stays in it.
- 5ad9dd3: Two ways to wire the services that looked right and were not safe now work, or say so.
  
  - **A store added in a later layer is swept too.** A password change or reset, a ban, a first proof of an address and an account deletion clear the user's API keys, OIDC tokens, pending grants and trusted devices from every store present when they are called, not only from those present when their own service was built. Before, an `ApiKeyStore` merged after `EmailPasswordService` kept its keys working after a password change.
  - **`Http.make` names a store they still cannot reach**, because only its own service was given it (`Layer.provide`): a warning by default, and the new `RevocationConfigError` under `strict`. Keep the store in `services` with `Layer.provideMerge`.
  - **`requireEmailVerification` is set once, on `EmailPasswordService`**, and `AuthLifecycleService` follows it. Breaking: a stack that sets it on both with different values, or on `AuthLifecycleService` alone, now fails to build with `AuthLifecycleConfigError`. Set alone there, it let unverified users sign in through `EmailPasswordService`; move it to `EmailPasswordService.layer({ requireEmailVerification: true })`. `AuthLifecycleConfig.requireEmailVerification` is deprecated, and still decides for an `EmailPasswordService` of another implementation that doesn't say.

## 0.22.0

### Minor Changes

- 8ef5056: Identity verification (KYC): send a user to a vendor that checks their identity document, and gate operations on the outcome.
  
  - **`./IdentityVerification`** (`Auth.IdentityVerification`): `IdentityVerificationService` starts or resumes a verification, handles the vendor's webhook, and reads or erases the verified person at the vendor. `requireVerified` and `isVerified` are the guards, with an optional `maxAge`.
  - **Vendors**: `stripeIdentity` and `persona`. `IdentityVerificationProvider` is the seam for another, and `verifyWebhookSignature` the webhook check both use.
  - The state is two user attributes, `identityVerification` and `identityVerified`, and no personal data. A sign-up and `UserService.updateUserAttributes` now refuse both keys, as they do the ban keys, so an application that already uses either name for its own attribute must rename it. The HTTP tier hides `identityVerification` from clients.
  
  The [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/identity-verification.md) covers the webhook route and each vendor's setup.

### Patch Changes

- 12516b4: Accept a DPoP proof on a request whose URL has a query string. `ResourceServer.authenticate` compared the proof's `htu`, without its query, with the whole request URL, so it refused every DPoP-bound token sent with a query. Both are now compared without query and fragment (RFC 9449 §4.3), as they are for `SessionBinding.verifyDpopProof` and the provider's `verifyAccessToken`.

## 0.21.3

### Patch Changes

- 9f4470f: Accept `@thomasfosterau/effect-jsonapi` 0.37 and 0.38 as a peer, so an app on either installs one copy. Behaviour is unchanged.

## 0.21.2

### Patch Changes

- 8ae1a50: Accept `@thomasfosterau/effect-jsonapi` 0.33 to 0.36 as a peer. Behaviour is unchanged.
- e357cc2: Spell out the one-letter parameter names in the declarations and doc comments, so an editor shows what each argument is. Behaviour is unchanged.

## 0.21.1

No changes in this release.

## 0.21.0

### Minor Changes

- cf74a5d: Consent, Shared Signals and SCIM each close a gap the security audit found.
  
  **OIDC consent is recorded per resource.** With several `resources` (RFC 8707), a user who approved a scope at one was not asked when the same client wanted it at another. `OidcConsent` gains `resources`, the consent page gets the `resource` it is asking about, and a request naming a resource the user has not approved asks again.
  
  Migration: keep the new field in your `OidcConsentStore` (a nullable JSON column will do) and run `Testing.oidcConsentStoreConformance`. A record without it covers only requests that name no resource, so those users are asked once more.
  
  **Shared Signals events that arrive out of order no longer lift a newer ban.** Under `onAccountDisabled: "ban"`, the ban records when its event happened (`attributes.banEventAt`), and an older `account-enabled` is ignored.
  
  **The Shared Signals stream limit is atomic.** Breaking for a custom `SsfStreamStore`: `create(stream, maxPerReceiver)` now takes the limit, checks it and inserts in one atomic step, and answers an `Option`, `None` at the limit. `effect-auth-orm`'s store does.
  
  **SCIM keeps an organization's last owner.** Deactivating the last active owner is a `409` when the organization does not manage them. A managed one is still deactivated, since the directory decides who left, and a warning is logged.
- f6bfa79: The last notes of the security audit are fixed.
  
  - **Device-bound sessions are rate limited by default**: `POST /device-bound-sessions` and `POST /device-bound-sessions/refresh` share 300 requests a minute for each address.
  - **A cached session is held to `deviceBoundSessions.required`**: a snapshot of a session that was never bound stops working when the registration window ends, not at the cache's `maxAge`. Binding a session clears its snapshot from the browser.
  - **`tokenExchangePolicy` can refuse a DPoP-bound token presented without its key**: the context holds `subjectBound` and `subjectKeyProved`.
  - **Remote key sets are capped at 1,000 URLs** for each service, dropping the least recently used, so URLs that tenants and registered clients choose cannot grow memory without end.
  - **Read scopes no longer fail the query** where `readScopeWhere` compares a boolean on SQLite, or where it or drizzle's `readScopeFilter` compares an `INTEGER` column on PostgreSQL with a fraction or a number past 32 bits.
- 874dec5: Sign in with FedCM, the browser's own prompt, on both sides ([guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/fedcm.md)).
  
  - **As the site:** `FedCm.FedCmService` signs users in with any FedCM identity provider (`FedCm.google` is a preset), over `POST /fedcm-sign-ins` and a `fedcm` credential on `POST /sessions`. In the browser, `client.fedCm.signIn()` runs the prompt and falls back to the provider's redirect without FedCM.
  - **As the identity provider:** `OidcProviderConfig.fedCm` serves `/.well-known/web-identity` and the `/fedcm/*` endpoints, and sign-in and sign-out answer `Set-Login`, which the client passes on to the browser. It needs an `OidcConsentStore` with the new optional `listByUserId`, and consents may carry `claims`: persist both in your own store.
  - `GoogleOneTapService` runs on the same code with its API unchanged, except that a fault in the nonce store is now an `AuthError` (a `500`) instead of a `GoogleOneTapError` with `ONE_TAP_TOKEN_INVALID`.
  - `"fedcm"` joins `SignInMethod`, so an exhaustive match over it needs a case.
- c4627a2: **Breaking:** the HTTP tier resolves its cookie settings once. Every exported `*GroupLayer` is now a layer value that reads the new `HttpCookieConfig` service, where most were functions of `(cookie, multiSession)`, and `groupLayers` takes one options object.
  
  - `Http.groupLayers(cookie, multiSession, signUpAttributes, sso, publicDocumentCacheControl)` becomes `Http.groupLayers({ cookie, multiSession, signUpAttributes, sso, publicDocumentCacheControl })`.
  - `Http.sessionsGroupLayer(cookie, multiSession)` becomes `Http.sessionsGroupLayer`, with `Http.HttpCookieConfig.layer(cookie, multiSession)` provided once to every group you mount.
  - `usersGroupLayer` reads the `SignUpAttributes` reference, and `authGroupLayer` reads `SsoRedirect` and `PublicDocumentCacheControl`. `groupLayers` provides all three from its options.
  
  `Http.make` and `Http.makeAsync` are unchanged.
- d2b954f: Add `./bcrypt`: `bcryptHashers` verifies `$2a$`, `$2b$` and `$2y$` hashes imported from an older system. List them in a `MultiAlgorithmVerifier` beside your hasher, and each user's next sign-in replaces their bcrypt hash. It needs the optional peer `@thomasfosterau/bcrypt`. The [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/bcrypt-migration.md) has the steps.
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
- d0d37e8: Fixes from a security audit:
  
  - **OIDC provider:** an authorization code presented twice at the same moment now revokes every token issued for it. Each presentation recorded a token family of its own, so the refused one could hide the family of the one that succeeded, whose tokens then stayed valid. `OidcTokenStore.create` must replace a record with the same `tokenHash`: a store that only inserts should upsert (`oidcTokenStoreConformance` checks it).
  - **OIDC provider:** the consent page is sent the `resource` a request names. Show it: it is the server the token will work at.
  - **OIDC provider:** redirects to the provider's own endpoints keep the prefix the handler is mounted under, and a request path that starts with `//` no longer yields a redirect to another host.
  - **SAML:** a response's `InResponseTo` and `Destination` are read from its root tag, never from an XML comment before it, which could make a response answer a request it was not issued for.
  - **SSO:** `SsoService.handleCallback` and `POST /sso/callback` take `providerId` and `iss`, and refuse a callback whose state was issued for another connection or whose issuer is not the connection's. Pass them, with a redirect URI per connection, to stop an identity provider mix-up.
  - **HTTP API and Shared Signals:** JSON nested more than 100 levels deep is refused with a `400` (or `invalid_request` for a security event token) instead of failing the server with a `500`.
  - **Resource server:** the URL a DPoP proof is checked against takes its host from the configured resource, even for a request path that starts with `//`.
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
- cf7749d: Wallet credentials: verify a mobile driving licence (ISO 18013-5 mdoc) or an SD-JWT VC that a user presents from their wallet, through the browser's Digital Credentials API over OpenID4VP or ISO 18013-7.
  
  - **`./DigitalCredentials`** (`Auth.DigitalCredentials`): `DigitalCredentialVerifier` asks for the claims a named policy lists and verifies the answer against a trust list you configure. `mdoc` and `sdJwtVc` are the two formats; `CredentialFormat` is the seam for another.
  - **`WalletSignInService`** links a credential to an account, signs in with it (behind the second-factor gate) and takes it as step-up evidence. It stores a keyed digest of the credential's subject and no claim.
  - **HTTP**: `POST /digital-credential-requests`, `GET` and `POST /digital-credential-links`, `DELETE /digital-credential-links/:id`, and a `digital-credential` credential for `POST /sessions` and `POST /reauthentications`. All answer `404` until the service is provided.
  - **Client**: `client.digitalCredentials` (`isSupported`, `signIn`, `link`, `reauthenticate`, `list`, `delete`).
  
  The [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/digital-credentials.md) covers setting up a trust list.

### Patch Changes

- a78f3bf: `normalizeDomain` and `normalizeEmail` are idempotent: a domain with a capital the URL parser refuses (Georgian `Ⴀ` to `Ⴥ`) now converts to punycode like its lower-case spelling, instead of being kept as lower-case Unicode. An identifier already stored in that Unicode form no longer matches, so re-normalize any such rows.

## 0.20.0

### Minor Changes

- 5d91095: Adds `AuthZen` (`./AuthZen`), the OpenID AuthZEN Authorization API 1.0. `pdpLayer` and `routes` serve the `Authorizer` as a policy decision point: evaluation, evaluations with all three semantics, metadata, and an optional resource search that refuses what it cannot enumerate. `remote` is a policy decided by an external PDP, which fails closed. `AuthorizationModel` gains `callerSuppliable` (entity types and actions) and `callerSuppliableContext`, which name what a caller may assert; the default is nothing.
  
  Also adds `Policy.all`, a permit that needs every one of its policies to match. `Authorizer.layer` accepts custom policies with requirements, which become the layer's. `Authorizer` gains `readScope`, and `decideRequest` an optional second argument for caller-supplied attributes; a hand-written `Authorizer` implementation must add `readScope`.
- 5ff9321: Deprecate the `./sql` stores and schema (`layer`, `migrate`, `schemaStatements`, `purgeExpired`, every `make…Store` and `…StoreLayer`). Use effect-auth-orm's `auth_*` preset (`@thomasfosterau/effect-auth-orm/Preset`) instead: its `migrate` moves a database `./sql`'s `migrate` created onto its tables, keeping the rows. `./sql` will be removed in a later 0.x minor; `readScopeWhere` stays.
- 03c72e0: Add `Auth.Domain` (`./Domain`): users, organizations, memberships, API keys and policies as [effect-domain](https://github.com/thomasfosterau/effect-domain) aggregates. `Domain.layer` provides `UserStore`, `UserServiceStore`, `ApiKeyStore`, `OrganizationStore` and `PolicyStore` over any backend that fills effect-domain's `Transaction`, `Outbox` and `Repository` ports and the new `Domain.Records`, and `Testing.memoryDomain()` is an in-memory one. `Domain.OwnedMaterial` is owned access as a trait other libraries' types can include. The core now depends on `@thomasfosterau/effect-domain`; existing stores are unchanged.
- 016adeb: Token introspection works over a service binding under the default IP rate limits. `POST /oauth2/introspect` answered `429` to any request with no client address, and limited an authenticated resource server to 600 calls a minute. The default rule now counts only calls refused with `401`, 60 a minute per address, so a caller with the right credentials is never limited.
  
  `EndpointRateLimitRule` gains `counts: "refusals"` for this. Use it only where callers hold a high-entropy secret. If you dropped the introspection rule from `defaultEndpointRules` to get past the `429`, you can put it back.
- c03b5bb: The OIDC provider accepts `application_type` (`web` or `native`) in dynamic client registration and in Client ID Metadata Documents, and applies the matching redirect rules: a web client's redirect URIs are https on a host other than a loopback one, a native client's are loopback http, https or a reverse-domain private-use scheme (RFC 8252 §7). Without it, the existing rule stands.
- b1a6dfe: The OIDC provider covers what the OpenID Basic and Config OP certification plans ask for, and CI runs both plans.
  
  - `POST /oauth2/authorize` takes the authorization request as a form, and answers a `303` to the same request as a `GET`. `POST /oauth2/userinfo` takes the access token in the `Authorization` header or as the form parameter `access_token`.
  - An authorization request with `request` or `request_uri` is refused with `request_not_supported` or `request_uri_not_supported`, where they were ignored. Discovery says neither is supported.
  - `JwtConfig.algorithm` accepts `RS256` (`JWT_ALGORITHM=RS256`), which OpenID certification requires of ID tokens. The default stays `ES256`. Call `rotateKey` after changing the algorithm.
  - Discovery's `id_token_signing_alg_values_supported` names the algorithm the provider signs with, where it always said `ES256` and `EdDSA`.
  - `./client/testing`'s `makeServerFixture` mounts the OIDC provider with `oidcProvider`.
  - **Breaking, if you implement `JwtService` yourself:** add `signingAlgorithms`. **Breaking, if you match on `JwtAlgorithm` exhaustively:** handle `RS256`.
- de0dbdc: The OIDC provider does RP-Initiated Logout and Back-Channel Logout, and CI runs the OpenID conformance suite's plans for both. `OidcProviderConfig.logout` turns them on; the [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/oidc-logout.md) has the setup.
  
  - `GET` and `POST /oauth2/end-session` end the browser's session for a client that proves it with an ID token, and return the user to a registered `post_logout_redirect_uri`. Any other request goes to the app's logout page.
  - With an `OidcLogout.OidcSessionClientStore`, an `HttpClient` (or an `OidcLogoutSender`) and `Plugins.OidcLogoutPlugin`, each client with a `backchannel_logout_uri` is posted a signed Logout Token when a session it holds a grant from ends. ID tokens then carry `sid`.
  - Clients register `postLogoutRedirectUris` and `backchannelLogoutUri` as trusted clients, through `/oauth-clients`, by dynamic registration or in a metadata document.
  - New hook `afterSessionsEnded`: every sign-out, revocation and eviction, with the stored session ids or the user whose sessions all ended.
  - `DeliveryScheduler.runDetached` runs work off the response path. `Testing.oidcSessionClientStoreConformance` checks an `OidcSessionClientStore`.
  - An outbound request answered with no body (`204`) reads as an empty body, where it failed.
  - **Breaking, if you implement `JwtService` yourself:** add `signLogoutToken`. **If you implement `OidcProviderService` yourself:** add `logoutEnabled`, `endSession` and `sessionsEnded`.
  - **If you implement `OidcCodeStore`, `OidcTokenStore` or `OidcClientStore`:** persist the new optional fields, `session` on a code, `sid` on a token, and `postLogoutRedirectUris`, `backchannelLogoutUri` and `backchannelLogoutSessionRequired` on a client. Without the first two, a refreshed ID token loses its `sid`.
- 4d09aac: The OIDC provider supports pairwise subjects and the `claims` request parameter.
  
  - `OidcProviderConfig.pairwiseSubjects: { secret }` (at least 32 bytes, kept for good: a new one changes every `sub`) gives each client sector its own `sub` for a user, in ID tokens, userinfo and introspection. Off by default. Turning it on changes the `sub` existing clients see. Clients whose redirect URIs span hosts can share a sector with `sector_identifier_uri` (`sectorIdentifierUri`). `verifyAccessToken` still answers your own user id.
  - `claims` asks for single claims in the ID token or userinfo, limited to the scopes the client may request and covered by consent. A requested `sub` that is not the signed-in user, or an essential `acr` that is not met, asks for one more sign-in and then answers `login_required` or `unmet_authentication_requirements`.
  - **Breaking, for your own stores:** persist the new optional `claims` (`{ idToken, userinfo }`) on `OidcCodeStore` and `OidcTokenStore` records, and `sectorIdentifierUri` on `OidcClientStore` clients. The code and token conformance suites check `claims`. Records without them keep working.
  - **Breaking, if you build the provider with `OidcProvider.make`:** it now requires `Mac` too.
- b1ac458: The OIDC provider takes pushed authorization requests (RFC 9126): `OidcProviderConfig.par` turns on `POST /oauth2/par`, whose `request_uri` stands for the request at `/oauth2/authorize`, and `par.required` refuses any other. It needs the new `OidcPushedRequestStore` (`memoryOidcPushedRequestStore`, and `Testing.oidcPushedRequestStoreConformance` for your own). An authorization code can be bound to a DPoP key (RFC 9449 §10), by the `dpop_jkt` parameter or a proof on the pushed request; a custom `OidcCodeStore` must keep the code's new `dpopJkt` and `requestUriHash`.
  
  `profile: "fapi2"` holds the provider to the authorization-server rules of the FAPI 2.0 Security Profile: pushed requests, `private_key_jwt` with the issuer as `aud`, DPoP-bound tokens, ES256 and EdDSA only, 60-second codes and refresh tokens that are not rotated. A configuration that contradicts it dies at build.
  
  A client assertion whose `iat` is more than 30 seconds in the future is now refused.
  
  Breaking: `OidcProviderService.authorizeAnonymous` can now also fail with `OidcProviderError`, for an unusable `request_uri`.
- 6229697: The OIDC provider answers the implicit and hybrid response types and `response_mode=form_post`, each off by default. `OidcProviderConfig.legacyResponseTypes` turns on `id_token`, `id_token token`, `code id_token`, `code token` and `code id_token token` for the clients whose `responseTypes` name them, with `nonce` required and `at_hash` and `c_hash` in the ID token. `formPostResponseMode` accepts `form_post` for any response type; after a consent page, the answer's new `formPost` holds what that page must post. Prefer `code` with PKCE: OAuth 2.1 drops the implicit and hybrid types.
  
  A `response_mode` the provider does not support is now refused with `invalid_request`; it was ignored. A custom `OidcCodeStore` must keep a pending consent's new `responseType` and `responseMode`, and a custom `OidcPushedRequestStore` the request's `responseMode`.
  
  `JwtService.signIdToken` takes an optional second argument, a function that adds claims once the signing algorithm is known.
- 016adeb: **Breaking for OIDC clients that read `email` or `name` from the ID token:** the provider's ID tokens no longer carry the claims of the `profile` and `email` scopes when an access token is issued too, as OpenID Connect Core §5.4 has it. Clients read them from userinfo, or ask for them in the ID token with the `claims` parameter. Set `idTokenScopeClaims: true` on the provider to keep the old behaviour.
  
  `OidcProviderConfig.profileClaims` maps a user to the other `profile` claims (`given_name`, `preferred_username`, `locale` and so on), and may replace `name` and `picture`. The mapped claims are listed in `claims_supported` and can be asked for by name.
- ed4c9df: The OIDC provider supports Front-Channel Logout and Session Management, both off by default.
  
  - `logout.frontchannel` loads each client's `frontchannelLogoutUri` in the user's browser as the session ends. `POST /oauth2/end-session/confirm` does the same for your own sign-out button.
  - `sessionManagement` adds `session_state` to authorization responses and serves the `check_session_iframe` at `/oauth2/check-session`.
  - Both rely on third-party cookies, which Safari and Firefox block. Prefer Back-Channel Logout where the client supports it.
  
  **Breaking** for a custom `OidcSessionClientStore`: it needs `listBySessionId`, which reads a session's records without taking them. `Testing.oidcSessionClientStoreConformance` checks it. A custom `OidcProviderService` needs `sessionManagementEnabled` and `frontchannelLogouts`.
- b2c691d: The OIDC provider honours the OIDC Core authentication request parameters. `prompt=login` sends the user to sign in once and then completes, where it used to loop; `max_age`, `id_token_hint`, `prompt=select_account` and `prompt=create` are supported, and `login_hint`, `acr_values` and `ui_locales` reach the login page. ID tokens carry `auth_time` and `amr`, and `acr` through the new `OidcProviderConfig.assurance`.
  
  - **Breaking, for your own `OidcCodeStore` and `OidcTokenStore`:** persist the new optional `authentication` (`{ authTime, amr?, acr? }`) on both records, and accept the code kind `sign_in`, whose `userId` names no user (`oidc-sign-in:<digest>`), so its column can't be a foreign key. `oidcCodeStoreConformance` and `oidcTokenStoreConformance` check `authentication`. Records without it keep working; their ID tokens have no `auth_time`.
  - **Breaking, if you call `OidcProviderService.authorize` yourself:** pass the session's `authentication` (`Reauthentication.authenticationOf(session)`), and handle the new `sign_in` result, a redirect like the others. `authorizeAnonymous` answers a request with nobody signed in.
  - Your login page must answer `prompt=login` with a new sign-in or a re-authentication, even when the user has a session.
  - `GET /oauth2/authorize` without a `client_id` or `redirect_uri` answers `400` whether or not the user is signed in, and has a default IP rate limit of 120 requests a minute.
  - `JwtService` has a new `verifyIdTokenHint`.
- 3a7fb45: The OIDC provider's token endpoint serves `client_credentials` and token exchange (RFC 8693), for a service acting for itself or for a user whose token it holds. The [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/mcp-provider.md#tokens-for-services) has the setup.
  
  - A client gets either grant only when it is confidential and registered for it: `grantTypes` and `scope` are new on `trustedClients`, `registerClient` / `updateClient` and `/oauth-clients`. A client without `authorization_code` needs no redirect URI. Dynamic registration still offers neither grant.
  - `client_credentials` issues a token with no user, its `sub` the client's id.
  - Token exchange trades an access token of this provider for one with one other audience and the same or fewer scopes, where `OidcProviderConfig.tokenExchangePolicy` allows it (without a policy, never). An `actor_token` names who acts for the subject, in the introspection answer's `act`. The new token expires no later than the one it came from, and is refused once that one is revoked.
  - `Http.ResourceServer`'s middleware also provides `CurrentPrincipal` (`User::"…"`, or `OidcClient::"…"` for a client's own token) and `CurrentCredential` (`"machine"`), so an `Authorizer` behind it decides for the token's holder. `OidcProvider.accessTokenPrincipal` answers the same principal.
  - **Breaking:** `userId` on `OidcAccessTokenInfo` (so on `CurrentAccessGrant`) and on `OidcIntrospection` is an `Option`, `None` for a client's own token, and both gain `act`, an `Option` too. An `AccessTokenVerifier` of your own must return both. `OidcToken.userId` is optional.
  - **Breaking, if you verify by introspection:** update resource servers before you register a client for `client_credentials`. An older `layerIntrospection` reads such a token's `sub` as a user id.
  - **If you implement `OidcTokenStore`:** allow a token without a `userId`, and persist the new optional fields `exchangedFrom` and `actor`. Without `exchangedFrom`, an exchanged token outlives the revocation of the one it came from. **If you implement `OidcClientStore`:** trusted and admin-created clients now use `grantTypes` and `scope`. `Testing`'s conformance suites check all of it.
- 13ba6ac: effect-auth-orm's `Preset` writes users, API keys and organizations through the core's `Auth.Domain` aggregates (new `Aggregates` module). Their `auth_*` tables gain a `version` column, which `Preset.migrate` adds; a database you move with migration files takes it from `FromSql.statements`, or from `FromSql.versionStatements` alone if it already moved. Pass `outbox` (`Aggregates.sqlOutboxLayer()`, say) to `Preset.layer` to record each write's domain events in its transaction. A write to a user, key or organization record that does not exist now fails with `AuthError` where it used to do nothing. The `effect_auth_*` tables and the stores over them are unchanged.
  
  `Domain.Records.find` takes a list for any field, and `Records.erase` deletes by the same lookup in one statement.
- 72d1a33: Add `PolicyEvaluator`, a seam for deciding declarative policies with another engine, such as Cedar. With one in context, `Authorizer` and `protectedField` ask it about declarative policies and the kernel about custom ones, and a forbid from either denies. Without one, nothing changes.
- deb55fc: Add `./SharedSignals`, the OpenID Shared Signals Framework. `SsfReceiver` verifies CAEP and RISC events from configured transmitters, pushed to `POST /ssf/events` or polled, and by default ends the sessions of the users they name. `SsfTransmitter` serves `/.well-known/ssf-configuration` and stream management, and `SharedSignalsPlugin` sends `session-revoked` and `credential-change` to receivers with retries. See the [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/shared-signals.md).
  
  - `JwtService` gains `signSecurityEvent`; a hand-written `JwtService` needs it.
  - `afterSessionsEnded` also names the user whose sessions a `"sessions"` event lists (`userId`).
- 3e114a8: An SSO identity provider can now sign its users out here: SAML 2.0 Single Logout and OIDC Back-Channel Logout, for the sessions a connection started. Providing an `SsoSession.SsoSessionStore` turns them on; the [guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/saml.md#single-logout) has the setup.
  
  - `GET` and `POST /sso/saml/slo/:providerId` take a signed `LogoutRequest`, end the session its `SessionIndex` names (or all of the user's from that connection) and answer a signed `LogoutResponse`. It needs `SsoConfig.samlSigning` and the connection's new `sloUrl` and `spSloUrl`, which the SP metadata then advertises.
  - `POST /sso/oidc/backchannel-logout/:providerId` takes a Logout Token, by `sid` or `sub`. It needs an `OidcJwtReplayStore`.
  - `SsoService.samlLogout(session)` ends a session here and answers the URL that signs the user out at the SAML IdP. `Http.make`'s `sso.logoutRedirectTo` is where the browser lands afterwards.
  - New hook `afterSsoLogout`, which `AuditPlugin` records with the connection's id, and new codes `SSO_LOGOUT_INVALID` and `SSO_LOGOUT_REPLAYED`. `Testing.ssoSessionStoreConformance` checks an `SsoSessionStore`.
  - Setting `SsoConfig.samlSigning` also signs every `AuthnRequest`.
  - Provide the `SsoSessionStore` to `MultiFactorService` and `OtpSecondFactorService` too, or a sign-in finished with a second factor can't be ended by the IdP.
  - **Breaking, if you implement `SamlVerifier` yourself:** add `verifyLogoutRequest`, `buildLogoutRequest` and `buildLogoutResponse`. **If you implement `SsoService` yourself:** add `samlLogoutRequest`, `samlLogout` and `oidcBackchannelLogout`.
  - **If you implement `SsoProviderStore`:** persist a SAML connection's `sloUrl` and `spSloUrl`. **If you implement `SamlReplayStore`:** accept the new kind `logout-request`.
- b15c341: `SsoError`, `OidcProviderError` and `JwtError` carry a code per failure (`SSO_STATE_INVALID`, `SSO_ASSERTION_REPLAYED`, `OIDC_CLIENT_NOT_FOUND`, `JWT_EXPIRED`, …) in place of the catch-all `SSO_ERROR`, `OIDC_PROVIDER_ERROR` and `JWT_ERROR`, which stay in `ErrorCode` but are no longer raised. The HTTP tier resolves the SSO and OIDC refusals through `Messages`, passing the error's own text as the `detail` parameter.
  
  Breaking: constructing one of these errors now takes a `code`, and a client matching the old codes must match the new ones. A state store that fails during an SSO callback, or a provider store that answers with the wrong record, is an `AuthError` (a logged `500`) instead of an `SsoError`.
- 13918e1: WebAuthn Level 3 features for passkeys:
  
  - `WebAuthnConfig.relatedOrigins` lets other sites use the relying party's passkeys, and `Http.make` lists them at `GET /.well-known/webauthn`.
  - `WebAuthnConfig.hints` reaches the creation and request options.
  - `WebAuthnConfig.prf` asks for the PRF extension and records whether a passkey supports it (`prfEnabled`).
  - The browser client adds `passkeys.upgrade()` (a passkey with no prompt after a password sign-in), `passkeys.syncWithAuthenticator()` and `passkeys.capabilities()`, keeps password managers in step through the Signal API, and uses the browser's own JSON helpers when it has them.
  - effect-auth-svelte adds `PasskeyUpgrade`.
  
  A passkey sign-in naming a credential the server does not hold still answers `401` "Passkey sign-in failed", now with the code `PASSKEY_UNKNOWN`. `WebAuthnService` has a new required member, `relyingParty`, so an implementation of your own must add it. The SQL schemas gain `auth_webauthn_credential_prf` (`./sql`) and a nullable `prf_enabled` column (effect-auth-orm): run `migrate`.

### Patch Changes

- 5d7c829: `JwtService.getJwks` makes the first signing key when there is none yet, where it answered an empty key set until the first token was signed. A verifier that cached that empty set could not verify the first tokens.

## 0.19.0

No changes in this release.

## 0.18.0

### Minor Changes

- 1cc7208: Widen the optional `@thomasfosterau/effect-jsonapi` peer range through `^0.32.0`, verified against 0.32.0. Add property coverage for untrusted redirect, DER/X.509, SAML scanner, cookie-cache, normaliser, Punycode, SCIM filter and IdP URL inputs. The private ORM adapter is verified against effect-orm 0.4.0 while retaining 0.3.0 peer support.

## 0.17.3

### Patch Changes

- 48a8151: Reject malformed indexed reads, including empty DER object identifiers and unknown Drizzle promoted-column mappings, instead of silently substituting fallback values. Also reject OIDC id_tokens exactly at their `exp` boundary.

## 0.17.2

### Patch Changes

- 207e557: Share Argon2 cost profiles, verify limits, configuration checks, input guards and PHC header decoding between the core and WebAssembly hashers. Preserve legacy argon2i/argon2d verification and the workerd memory ceiling, and enforce the shared stored-hash bounds before either KDF runs.
- c8d1102: Harden identity-provider URL checks against multiple trailing dots and block the reserved 6to4 relay anycast, IPv4 documentation, IPv6 benchmarking and RFC 9637 documentation ranges. Preserve the distinct IPv4-compatible and IPv4-mapped forms when expanding IPv6 addresses for CIDR matching.

## 0.17.1

No changes in this release.

## 0.17.0

### Minor Changes

- 70253d2: `GoogleOneTapError` now carries a stable per-failure `code` (`ONE_TAP_TOKEN_INVALID`, `ONE_TAP_NONCE_UNKNOWN`, `ONE_TAP_NONCE_EXPIRED`, `ONE_TAP_ACCOUNT_UNAVAILABLE`, `ONE_TAP_EMAIL_IN_USE`) instead of only the generic `GOOGLE_ONE_TAP_ERROR`, with matching entries in the default message catalogue. The HTTP tier already forwards `code` on the 401. Breaking for callers that construct or pattern-match `GoogleOneTapError` without `code`.
- a6c7a4b: OIDC provider: accept Client ID Metadata Documents (MCP 2026-07-28's preferred registration) under the new `clientIdMetadataDocuments` option. A `client_id` that is a canonical https URL is fetched through the outbound URL policy, checked (matching `client_id`, redirect URIs, no shared secret, size and content type), cached by its `Cache-Control` within a cap, and optionally limited to `allowedHosts`. Discovery advertises `client_id_metadata_document_supported`. The consent page now also gets `redirect_host`, `localhost_redirect`, and for such clients `metadata_document` and `client_host`.
- 35ac7a3: OIDC provider: every authorization response, success or error, carries the issuer as `iss` (RFC 9207), and the discovery documents advertise `authorization_response_iss_parameter_supported: true`. `OidcProviderService` gains an `issuer` member.
- 1df2ed0: OIDC provider: plain OAuth requests without `openid`, for resource servers such as MCP. `resources` entries may be `{ uri, scopes }`, and a resource's scopes are granted only in a request naming that resource. `/authorize` and dynamic registration accept any non-empty set of supported scopes; an ID token is issued only with `openid`, userinfo refuses a token without it, and a plain OAuth grant gets a refresh token without `offline_access` when the client may use the `refresh_token` grant. `scopes_supported` lists the resources' scopes too.
- e2555eb: Add `ResourceServer` to `./http`: Protected Resource Metadata routes (RFC 9728), a bearer middleware that checks a token for one resource and provides `CurrentAccessGrant`, the `401` / `403` challenges with `resource_metadata` and `insufficient_scope`, scope implications, and an `AccessTokenVerifier` seam with a layer over the in-process OIDC provider.
- 43de781: SCIM PATCH and list fixes, and one fewer session read under `cnsa2`.
  
  - `emails[value eq "…"]` and `emails[type eq "work"]` paths (with or without `.value`) now select the addresses they name. A `remove` on a filtered path unclaims only the selected address, where before it unclaimed every secondary email. Any other `emails[...]` filter is a `400 invalidPath`.
  - `replace` on `emails` now replaces: the new addresses are claimed, then the selected addresses not kept are unclaimed (the `userName` address always stays), as `PUT` does. Before, it only added.
  - A present `emails` or `members` value that is empty or holds an entry that is neither a string nor `{ value: string }` is a `400 invalidValue`. Before, it was skipped, and an empty result meant "remove every member" or "every address". Only a `remove` with no value at all still clears. `add` and `replace` with no value are a `400 invalidValue`; `replace` on `members` with `[]` still empties the team.
  - `displayName eq` group filters compare case-insensitively, as the advertised `caseExact: false` says.
  - `listGroups` reads team members for the returned page only, and `listUsers` / `getUser` read each member's identifiers once; the `externalId` filter builds resources only for matching users.
  - Under the `cnsa2` crypto profile, `validateSession` reuses the read that found the session's digest instead of reading the session again.
- a02d097: Add token introspection (RFC 7662): `OidcProviderConfig.introspection` lists the clients that may call the new `POST /oauth2/introspect` endpoint, `OidcProviderService.introspect` answers from the token store (so a revoked token is inactive at once), and `ResourceServer.AccessTokenVerifier.layerIntrospection` verifies access tokens from another Worker over an `HttpClient`, with the resource's own audience and DPoP checks run by the provider.

### Patch Changes

- e26f13d: Tidy Effect idioms the lint flagged, with no change in behaviour: `ClientCertificateSignInService.signIn` is an `Effect.fn` (its span keeps its name), the tagged errors `DeviceBoundSessionError`, `DpopProofError` and `TestingInProductionError` carry the repository's brand, and a few `Option` lookups use `Effect.fromOption` / `Effect.asSome`.
- 75ee30b: `JwtService.verify` no longer re-imports the verifying public key on every call: the `Jwks` importer built by `JoseJwks.makeLocal` is memoised on a content fingerprint of the key set (ids, algorithms, public JWKs) and rebuilt only when the fingerprint changes. Verification results are identical; the per-call retirement filter still runs.
- 2cc7e33: HTTP tier: new opt-in `publicDocumentCacheControl` option on `Http.make` sets `Cache-Control` on the public documents (`/jwks`, the OIDC provider's `/.well-known/jwks.json`, and the discovery documents). Off by default, since key rotation makes a new key active at once and a downstream-cached JWKS could outlive a relying party's refetch window.
- e82fe2a: Small cleanups from the architecture audit: second-factor gate adapters keep the domain error as `cause` on the `AuthError` they raise (the shared `totpSecondFactorGate` is exported from `MultiFactor` and reused by `TrustedDevice`); `PasswordHasher.needsRehash` now returns `Effect<boolean, HashingError>` instead of a synchronous boolean, removing `Effect.runSyncExit` from library code (breaking for custom hashers); an orphaned JSDoc on `requireUsableConfig` is moved to the function it documents.
- 30aae10: OIDC provider: an authorization request with a `code_challenge` and no `code_challenge_method` is refused with `invalid_request`. RFC 7636 reads an absent method as `plain`, which the provider does not support; it was stored as S256 and then failed at the token endpoint.
- 769e9e1: OIDC provider: a refresh request whose `scope` is wider than the grant is refused with `invalid_scope` before the refresh token is rotated, so the client can retry with the same token instead of having its whole grant revoked as token reuse.

## 0.16.0

### Minor Changes

- 3e38a72: Correctness fixes from the 17 December audit:
  
  - **Password reset keeps the policy's refusal.** `PasswordResetService.resetPassword` fails with the `PasswordPolicyError` itself (`PASSWORD_TOO_SHORT` and the rest) instead of a generic `PasswordResetError`, and `POST /password-resets/redemptions` answers `400` with that code in `meta.code`. The reset token is not spent, so the user can try another password. Breaking for callers that `catchTag("PasswordResetError")` to see a policy refusal.
  - **Ids and salts come from the `SecureRandom` in context.** `EmailPasswordService` and `AuthLifecycleService` resolve `SecureRandom` in `make` (`EmailPasswordService.layer` now provides `PlatformCrypto.layer`, as the other service layers do; a direct `EmailPassword.make` caller provides a `SecureRandom`). The `./sql` user stores, the drizzle `EmailPasswordStore`, `argon2idHasherLayer` and effect-auth-argon2's `argon2HasherLayer` use the `SecureRandom` in context where they are built, falling back to Web Crypto, so a seeded or validated generator is no longer bypassed.
  - **Follower and member lookups can fail.** `OwnedAccess.IsFollower.isFollower` and `IsMember.isMember` now have an error channel, `OwnedAccess.RelationLookupError`, and `relationFacts`, `OwnedAccess.canView` and `ReferenceAccess.canView` pass it on instead of reading an outage as "not visible". An unprovided seam still answers `false`. Wrap a seam's layer in `OwnedAccess.isFollowerOrNobody` / `isMemberOrNobody` to keep the old answer, logged. Breaking for implementers who typed the error channel as `never` explicitly, and for callers relying on `canView` never failing. The drizzle `isFollowerLayer` / `isMemberLayer` accept the new error type.
  - **The OpenAPI cookie scheme names the real cookie.** `AuthMiddleware`'s cookie scheme is now keyed `sessionCookie` (was `conduit_session`) and advertises the cookie the default configuration sets, `__Host-conduit_session`. `makeAuthMiddleware(config)` builds a middleware tag and layer whose scheme names the cookie a given `CookieConfig` sets, and `sessionCookieSecurityFor(config)` the scheme alone. Breaking for code that implements `AuthMiddleware`'s handlers itself (`conduit_session` is now `sessionCookie`). The cookie name is unchanged.
  - **SSO, OIDC provider, Google One Tap and JWT errors carry a `code`** (`SSO_ERROR`, `OIDC_PROVIDER_ERROR`, `GOOGLE_ONE_TAP_ERROR`, `JWT_ERROR`), which the HTTP tier now sends with their refusals. A failure of the identity provider during the SSO callback (the code exchange or profile fetch) is the new `SsoUpstreamError` (`SSO_UPSTREAM_FAILED`), answered as a logged, generic `500` instead of a `400` carrying the IdP's answer. Breaking for callers that caught those failures as `SsoError`.
- 21f976b: Depend on effect-connect `^0.10.0`. That release refuses line breaks in email subjects and custom headers, ignores `RESEND_BASE_URL` / `TWILIO_BASE_URL`, and reports a no-op transport's drop as `dropped: true`. An app that provides its own effect-connect provider layer must move to 0.10 too, so both share one `EmailService`.
- cd55efa: Depend on `@thomasfosterau/effect-connect` ^0.9.0. Its `EmailAddress` is stricter: it rejects quoted local parts, domain literals such as `a@[192.0.2.1]`, whitespace and the address-list specials. effect-auth's own sign-up checks already refuse most of these, but an address that passes them and fails effect-connect's schema now fails to send with `EmailValidationError` instead of being sent.
- e1b7c6c: Add `SessionStore.SessionUserReader`, an optional joined read of a session and its user, and `./sql`'s `SessionUserReaderLayer`: provided, `validateSession` reads both in one statement instead of two. It is not in any default layer, since a join bypasses an overridden `UserStore`.
  
  Add the optional `RateLimitStore.incrementUnlessBlocked`, which counts an attempt and reads the key's block in one store call; `RateLimiter.consumeToken` uses it when present. `./sql`'s store and the memory store implement it.

### Patch Changes

- e1b7c6c: Sessions and requests:
  
  - A new session's `expiresAt` now starts at the idle deadline (capped by `activePeriod`), not at `activePeriod`, so a session never used again expires after `idlePeriod`.
  - `SessionService.layer` refuses an `updateAge` that is not shorter than `idlePeriod` (`SessionConfigError`), since such a throttle would let an active session idle out.
  - The `RateLimiter` refusal that starts a block now names the block's end in `retryAfter`.
  - An OAuth token refresh whose response states no `expires_in` clears the replaced token's `expiresAt` instead of keeping it.
  - Verifying a JWS with a JWK reuses the imported key for the same key and algorithm.
  - The session cookie cache imports its HMAC and AES-GCM keys once per secret.
  - `AuthMiddleware`'s `bearer` fallback no longer validates a token the `conduit_session` path already refused.
  - `./sql`'s RBAC entity resolver reads every user's roles in batched `IN` queries rather than one query per user, and `UserStore.get` no longer selects the password hash.

## 0.15.0

### Minor Changes

- 171a4a1: Depend on `@thomasfosterau/effect-connect` ^0.8.0, which quotes recipient display names and rejects control characters in them. effect-auth puts no user-supplied name in an email, so sign-up, verification and reset mail are unaffected; a `ConnectEmailSenderConfig.from.name` containing a line break or other control character now fails with `EmailValidationError`.

## 0.14.0

No changes in this release.

## 0.13.0

### Minor Changes

- ff6e2ef: Add account hygiene primitives (ISM-1404, ISM-1647, ISM-1648, ISM-2011):
  
  - A per-user `phishingResistantOnly` mark, set with `AdminService.setPhishingResistantOnly`. While it is on, `SessionService.createSession` issues that user an interactive session only from a passkey sign-in, and `ReauthenticationService` refuses any other step-up, both with the new `PhishingResistantRequiredError` (`PHISHING_RESISTANT_REQUIRED`, `403` over HTTP). Turning it on revokes the user's sessions.
  - `AdminConfig.privilegedRevalidationPeriod`: `setRole` stamps `roleRevalidateBy` on a user it makes an administrator, `AdminService.revalidateRole` lets another administrator renew it, and past it `requireAdmin` refuses with `AdminError` `code: "ROLE_REVALIDATION_REQUIRED"`.
  - `AccountActivityStore` records each interactive sign-in, and `AccountHygieneService` (`layer`, or `layerScheduled` with a `Schedule`) bans accounts idle past a configured period and revokes their sessions, API keys, OIDC tokens and pending grants. `./sql` adds the `auth_account_activity` table (run `migrate`) and `AccountActivityStoreLayer`, now part of `layer`; `Testing.memoryAccountActivityStore` is the in-memory store.
- c9fe22f: Add `AdminConfig.requireSecondFactor` (default off). When it is set, an administrator with no verified second factor is refused by every `AdminService` method and every platform-admin HTTP gate (SSO providers, OAuth clients, domain attestation) with `AdminError` `code: "SECOND_FACTOR_REQUIRED"` (a `403` whose `meta.code` says so), which the app can turn into an enrolment prompt. A factor is a verified TOTP enrolment in the `MultiFactorStore` by default (the layer dies without one), or whatever `AdminConfig.hasSecondFactor` reports. `AdminService.requireAdmin` is the new gate, and `isAdmin` stays the role-and-id rule. `ErrorCode.SECOND_FACTOR_REQUIRED` is new.
- 5da7282: Spend the last four single-use artifacts atomically. `ChallengeStore`, `EmailOtpStore`, `PhoneOtpStore` and `OtpSecondFactorStore` gain a required `consume` (an atomic get-and-delete), and the services spend through it, so of concurrent requests presenting one passkey assertion, OTP code, second-factor code or One Tap credential only one succeeds. A WebAuthn challenge is now spent before its response is verified, so a failed verification cannot be retried with it.
  
  `CredentialStore` gains a required `recordAuthentication`, a compare-and-set on the signature counter (`counterAdvances`; `applyCredentialUse` is the contract as a pure function); passkey sign-ins no longer write through `update`.
  
  `GoogleOneTapNonceStore` is now `create` and `consume`, keyed on the nonce's SHA-256 digest rather than the raw nonce; `get` and `delete` are gone. Nonces issued before the upgrade are refused once.
  
  `Testing` adds `otpSecondFactorStoreConformance` and `googleOneTapNonceStoreConformance`, and the challenge, email OTP and phone OTP suites gain concurrent-redemption cases.
- 2712b52: Failed sign-ins, lockouts and authorization denials are now audited. A new `afterAuthenticationFailure` hook fires whenever a flow that fired `beforeAuthenticate` fails (a plugin refused it or the credential did not check out), with the attempt's method, handle and user and a stable `reason` (`invalid-credentials`, `second-factor-failed`, `locked`, `rate-limited`, `captcha-failed`, `banned`, `unverified`); it never carries the credential or captcha token, and an `AuthError` fires nothing. `Authorizer.layer` takes an `onDecision` tap, and `auditAuthorizationDecision` logs each denial as `authz_fail`.
  
  `AuditPlugin` now logs under the OWASP Logging Vocabulary names (`user_created`, `authn_login_success`, `authn_login_fail`, `authn_login_lock`, `excess_rate_limit_exceeded`, `authn_password_change`, `session_logout`, `authz_admin`) with the vocabulary's `event` field and the client address when a `ClientIP` is in scope. The old message names (`auth.signIn`, ...) move to an `alias` field, kept for one minor: update log filters that match on them. It also logs password resets.
- d348b95: The OIDC provider, device grant, dual-authorization and SAML replay records now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`.
  
  Breaking: these fields and arguments change type from `number` to `DateTime.Utc`.
  
  - `OidcClient.createdAt` / `updatedAt`; `createdAt` / `expiresAt` on `OidcAuthorizationCode` and `OidcToken`, and `OidcToken.absoluteExpiresAt`; `OidcConsent.createdAt` / `updatedAt`; `OidcAccessTokenInfo.expiresAt`; the `expiresAt` that `OidcJwtReplayStore.claim` takes.
  - `DeviceAuthorizationRecord.createdAt` / `expiresAt` / `lastPolledAt` (a request not yet polled holds the new `NEVER_POLLED`, the epoch), `DevicePollTouch.lastPolledAt`, `DeviceAuthorizationStore.settle`'s `now`, and `DeviceAuthorizationRequest.expiresAt`.
  - `DualAuthorizationRequest.createdAt` / `expiresAt` / `decidedAt`, `Approval.approvedAt` / `authenticatedAt`, `Settlement.decidedAt`, and the `now` of `DualAuthorizationStore.listPending` / `addApproval` / `settle`, `applyApproval` and `applySettlement`.
  - `SamlReplayRecord.createdAt` / `expiresAt`.
  
  A store implemented outside this package converts at its boundary (`DateTime.makeUnsafe(ms)` in, `DateTime.toEpochMillis` out). Stored data and wire formats are unchanged: `./sql` keeps epoch milliseconds, the OAuth client resource and RFC 7591 response keep their numbers, and `approvalContext` still hands the policy kernel epoch milliseconds.
- 94e08d5: An email change is confirmed only by the account that asked for it. `AccountManagementService.confirmEmailChange` takes the requester's user id beside the token (breaking) and refuses a token another account asked for as it refuses an unknown one, keeping the token. `POST /email-changes/redemptions` now needs the requester's session (`401` without one), so the holder of the new address, or a mail scanner following the link, can no longer attach it, verified, to someone else's account.
- e9822da: Bound concurrent password hashing. `Password.withConcurrency(hasher, permits?)` runs at most `permits` of a hasher's `hash` and `verify` calls at once (an `effect/Semaphore`; the rest wait), so a burst of sign-ins, decoy verifies included, no longer holds a memory-hard KDF's memory for every attempt at once. `Password.argon2idHasherLayer` and effect-auth-argon2's `argon2HasherLayer` apply it by default, at `Password.defaultHashingConcurrency()` (the runtime's reported parallelism, 1 on Workers, else 4); their new `concurrency` option sets the bound, and `false` removes it. A bound that is not a positive integer throws `Password.HashingConcurrencyConfigError` when the layer is built.
- 138f79e: API keys, OAuth account links, multi-factor enrolments, passkeys and JWT signing keys now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`.
  
  Breaking: these fields and arguments change type from `number` to `DateTime.Utc`.
  
  - `ApiKey.createdAt` / `updatedAt` / `expiresAt` / `lastUsedAt` / `lastRefillAt`; `ApiKeyUpdate.expiresAt` / `lastRefillAt`; `ApiKeyUse.usedAt` and its `refill.from` / `refill.to`.
  - `OAuthAccount.createdAt` / `updatedAt` / `expiresAt`.
  - `MultiFactorRecord.createdAt` and `WebAuthnCredential.createdAt`.
  - `JwtKeyPair.createdAt` / `retiredAt`, `GeneratedJwtKeyPair.createdAt`, the `retiredAt` that `JwtKeyStore.retire` takes, `JwtSignResult.expiresAt`, and `Signer.SignerKey.retiredAt`.
  
  A store or signer implemented outside this package converts at its boundary (`DateTime.makeUnsafe(ms)` in, `DateTime.toEpochMillis` out). Stored data and wire formats are unchanged: `./sql` and the drizzle stores keep their columns, and the `api-keys`, `passkeys` and `tokens` resources keep epoch milliseconds. `PATCH /api-keys/:id` now refuses an `expiresAt` outside the range of a date with `400`.
- 867ddf0: Add crypto profiles (`./CryptoProfile`, `Auth.CryptoProfile`): `classic` (the default), `fips` and `cnsa2`, set with `CryptoProfile.layer(profile)`. Each service checks its algorithms against the profile when its layer is built and dies with `CryptoProfileError` on one it refuses: `JwtService` and `RemoteJwksVerifier` (no EdDSA under `fips`, ES384 only under `cnsa2`), the WebAuthn service (no EdDSA under `fips`, ML-DSA-87 only under `cnsa2`) and every service that takes a `PasswordHasher` (PBKDF2 only under `fips`, `pbkdf2-sha512` only and no pepper under `cnsa2`). `WebAuthnConfig.algorithms` is a COSE allow-list that narrows the passkey algorithms for any profile; a stored passkey outside it is refused at sign-in. `Password.pbkdf2Hasher({ hash: "sha512" })` writes `pbkdf2-sha512` hashes (210,000 iterations by default), and `PasswordHasher.wraps` names the hasher a peppered one wraps.
- 114fc40: `DeliveryScheduler.layer({ shutdownTimeout })` runs the sends that stay off the response path on fibers held in the layer's scope. They still outlive the request, but closing the layer now waits for the sends in flight (10 seconds by default) and then interrupts the rest, so a long-lived server no longer drops them, or leaves them running, when it shuts down. `DeliveryScheduler.forkDetach` and the behaviour with no scheduler are unchanged.
- 3f997bb: Bind browser sessions to a device key with Device Bound Session Credentials (W3C DBSC). With `Http.make`'s new `deviceBoundSessions` option (off by default) and a `RootSecret`, an `OidcJwtReplayStore` and the `SessionStore` in `services`, every session-issuing response offers `Secure-Session-Registration`. A supporting browser registers at `POST /device-bound-sessions`, binding the session to the key it proves (`Types.DEVICE_BOUND_KEY_ATTRIBUTE`), and renews a short-lived bound cookie (`<session cookie>_dbsc`, `boundCookieMaxAge` seconds, default 600) at `POST /device-bound-sessions/refresh` with a proof by that key. A bound session then validates only beside a current bound cookie, so a stolen session cookie stops working once the bound cookie expires; the session cookie cache never snapshots one. With `deviceBoundSessions: { required: true }`, a session presented through the session cookie is refused once it is `registrationWindow` seconds old (default 60) and still unbound. The new `DeviceBoundSession` module (challenges, bound cookies, proof verification, `PresentedBoundCookie`, `requireBoundCookie`) lets a host that serves the HTTP groups itself do the same. The server fixture in `./client/testing` takes a `deviceBoundSessions` option.
- 22912d9: Drizzle stores for account hygiene and the per-user session cap:
  
  - `AccountActivityStore` (`Drizzle.AccountActivityStore.layer(tables)`) keeps each user's last sign-in in the new `effect_auth_account_activity` table on PostgreSQL, SQLite and MySQL, so `AccountHygieneService` runs on drizzle. Run the new table's DDL from `migrationStatements`, or generate it with drizzle-kit.
  - `SessionStore.createWithinLimit`, so `SessionConfig.maxSessionsPerUser` works over the drizzle session store. It runs in one `db.transaction` that first locks the user's row; a driver without transactions (D1, `mysql-proxy`) fails the call.
  - `Testing.accountActivityStoreConformance`, the `AccountActivityStore` contract as a conformance suite.
- ca1085d: Add `DualAuthorization`: a service that holds a sensitive action until other principals approve it (the two-person rule). `request`, `approve`, `reject`, `cancel` and `execute` each act as the current principal. Approvals, rejections and execution are decided by the `Authorizer`, with the request's approvals in the policy context (`requester`, `approvers`, `approvals`, `approvalCount`), so a policy decides the quorum. The requester can never approve their own request, `minimumApprovals` (default 1) is a floor no policy can lower, the action runs at most once, and every step is logged and reported to `onEvent`. `DualAuthorizationStore` has an in-memory store (`Testing.memoryDualAuthorizationStore`) and a SQL one (`./sql`'s `DualAuthorizationStoreLayer`, over two new tables), with `Testing.dualAuthorizationStoreConformance`.
  
  `Authorizer.authorize` and `check` now drop the context keys `dualAuthorizationRequest`, `requester`, `requestedAction`, `approvers`, `approvals` and `approvalCount` from a call site's context. Code that passed one of those names for its own purposes must rename it.
- c572ba4: Every duration option now takes a `Duration.Input` (`"15 minutes"`, `Duration.hours(1)`, or a number of milliseconds as before), decoded once where the layer is built. A value that is not a finite, positive duration (`NaN`, `Infinity`, a negative number, an unparsable string) dies at build with `LifetimeConfigError`, `RateLimiterConfigError` or `SessionConfigError` naming the option, rather than being read as zero.
  
  Breaking: the options whose names carried a unit lose it, and three options counted in seconds now count in milliseconds.
  
  - `RateLimitConfig.windowMs` / `blockDurationMs` → `window` / `blockDuration`; `TokenBucketConfig.refillIntervalMs` → `refillInterval`; `EndpointRateLimitRule.windowMs` / `blockDurationMs` → `window` / `blockDuration`; `RecipientSendLimit.windowMs` → `window`. `RateLimit.windowMillis`, `blockMillis` and `refillIntervalMillis` read them as milliseconds.
  - `CloudflareAccessConfig.clockToleranceMs`, `keysTtlMs`, `minRefreshIntervalMs`, `fetchTimeoutMs` → `clockTolerance`, `keysTtl`, `minRefreshInterval`, `fetchTimeout`.
  - `OutboundHttp.Limits.timeoutMs` → `timeout`; `RemoteJwksConfig.cacheTtlMs` → `cacheTtl`; `GoogleOneTapConfig.nonceTtlMs` → `nonceTtl`; `AccountLockoutConfig.lockoutDurationMs` → `lockoutDuration`.
  - `SsoConfig.samlClockSkewMs` → `samlClockSkew`; `SamlVerifyInput.clockSkewMs` → `clockSkew`.
  - `ClientCertificateConfig.clockToleranceMs` → `clockTolerance`; the CRL `RevocationConfig.gracePeriodMs` → `gracePeriod`.
  - `DeviceAuthorizationConfig.interval` and `Http.make`'s `deviceBoundSessions.boundCookieMaxAge` / `registrationWindow` were seconds and are now a `Duration.Input` (write `"5 seconds"`); each must be a whole number of seconds, so an old bare `5` fails at build instead of meaning 5 ms.
  
  Store contracts, wire formats and stored records keep their numbers: `ApiKey.rateLimit.windowMs`, `RegisterAttemptOptions.lockoutDurationMs`, the `*_MS` environment variables, TOTP `period` and every `expires_in`.
- 90b0f1a: Depend on `@thomasfosterau/effect-connect` `^0.7.0` (was `^0.6.0`), and admit effect-jsonapi 0.25 to 0.28 in the optional peer range (`^0.24.0 || … || ^0.28.0`).
  
  Migration: an app that provides effect-connect's `EmailService` or `SmsService` to effect-auth moves to effect-connect 0.7 too, so both share one copy of the service tags.
- 7182848: `AccountManagementService.requestEmailChange` no longer tells a taken address from a free one: it writes the same token either way, sends the confirmation off the response path through the `DeliveryScheduler`, and caps requests per new address (`recipientSendLimit`, default 5 an hour, `RateLimitError` past it). The layer now needs a `RateLimitStore`. The `AuthLifecycleService` existing-account notice is capped per address the same way (`AuthLifecycleConfig.recipientSendLimit`); a capped sign-up is answered as any other with the notice unsent.
- 5d2763e: Email verification links now expire after one hour by default instead of 24 (`EmailVerificationConfig.expiresIn`; set `24 * 60 * 60 * 1000` to keep the old lifetime). `AuthLifecycleService` can verify with a one-time code instead of a link: `AuthLifecycleService.layer({ verification: "code" })` sends an `EmailOtpService` code (purpose `"email-verification"`) at sign-up and on the sign-in resend, and the new `verifyEmailCode({ email, code, requesterId? })` redeems it, bound to the requesting session's user when `requesterId` is given. `POST /email-verifications/redemptions` accepts `{ email, code }` beside `{ token }`, and the client's `verifyEmail` takes either. `AuthLifecycleService` now resolves `EmailVerificationService` and `EmailOtpService` optionally and dies with `AuthLifecycleConfigError` when its mode's service is missing; a custom implementation of the service must add `verifyEmailCode`.
- 7438828: Changing a credential or the address of record now evicts the old holder completely. A password change or reset revokes the user's API keys, the OIDC provider's tokens and consents and every pending grant (password-reset links, email-change and deletion tokens, unexchanged OIDC codes, device-grant requests, one-time tokens), whatever `revokeOtherSessions` says. Setting a first password, confirming an email change and disabling multi-factor revoke the pending grants, and a confirmed email change also revokes the trusted devices. `POST /api-keys` now needs a session signed in within the last five minutes (`403 REAUTHENTICATION_REQUIRED`), except a device session whose grant carries `API_KEY_CREATE_SCOPE`.
- 54dd0ed: `Http.make`'s CSRF check reads Fetch Metadata first. A write's `Sec-Fetch-Site` decides before its `Origin`: `same-origin` passes, `same-site` and `cross-site` pass only with an `Origin` that is the request's own or in `trustedOrigins`, and `none` or an unknown value is refused (`403`). Without it, `Origin` and then `Referer` decide as before.
  
  **Breaking:** a write that carries the session cookie (or the multi-session device list) and none of `Sec-Fetch-Site`, `Origin` and `Referer` is now refused with `403`. Bearer and API-key callers send no cookie and are unaffected. A server-side caller that forwards a browser's cookie must forward its `Origin` or `Sec-Fetch-Site` too: `RemoteSession` now forwards `sec-fetch-site` by default (`defaultForwardedHeaders`), and the SvelteKit actions forward it beside `origin`. To roll the check out, set `csrf: { fetchMetadata: "report" }`, which logs each request the check would refuse and applies only the `Origin` / `Referer` check. `./client/testing`'s `makeCookieJarFetch` sends `Sec-Fetch-Site: same-origin`, as a browser does.
- 9930ff5: The first proof of an address now removes every pending grant the earlier holder could come back with, not only their credentials: an approved device grant not yet polled, an OIDC authorization code not yet exchanged, a one-time token, a password-reset token and a pending email-change or deletion token. A ban and SCIM deactivation (`revokeStandingAccess`) also remove the device grants, OIDC codes and one-time tokens, and deleting a user deletes them.
  
  A password reset is now a mailbox proof like the others: on an unverified address it runs the first proof before writing the new password, so a squatter's API keys, passkeys, OAuth links and multi-factor enrolment go, and it refuses a link once the account no longer holds the address it was sent to.
  
  Breaking for custom stores: `DeviceAuthorizationStore`, `OidcCodeStore` and `OneTimeTokenStore` each require a `deleteByUserId` (for one-time tokens, by `subject`). The memory stores, the Drizzle `DeviceAuthorizationStore` and the `./testing` conformance suites cover it.
- 3d0546a: `HaveIBeenPwnedPlugin` takes `checkOnSignIn: "mark" | "refuse"` to re-check a password at sign-in, after it checks out and before the session: `"mark"` sets the client-hidden `passwordCompromised` user attribute (cleared by a clean check, a reset or a change), `"refuse"` fails with `PwnedPasswordError`. An unavailable API never blocks a sign-in. The new `afterPasswordVerified` hook fires on every correct password in `EmailPasswordService.signIn` and `UsernameService.signIn`.
- 4070981: Harden the HTTP tier.
  
  - **Breaking:** an API key's `permissions`, `remaining` and `rateLimit` are now set only by the server. `POST /api-keys` and `PATCH /api-keys/:id` answer `403` when a request sets one, so an application may treat them as granted authority. To let owners narrow their own keys as before, pass `Http.make({ apiKeyClientAttributes: Http.API_KEY_AUTHORITY_ATTRIBUTES })` (or name the ones you allow), and then never read them as authority. A key's `permissions` in a request is bounded at 8 KiB as JSON.
  - `defaultEndpointRules` covers `POST /email-changes/redemptions`, `POST /account-deletions/redemptions`, `GET /oauth2/userinfo`, the RFC 7592 `/register/{clientId}` calls and every `/scim/v2` route.
  - Every answer to a request that presented a session, a SCIM token or a registration access token is `Cache-Control: no-store`, so a shared cache never serves one caller's `GET /sessions`, `/api-keys` or `/admin/users` to another.
  - `makeAuthorizationMiddleware` answers every refusal with the one `403` `Not authorized` and no `code`; the decision's reason is logged, not returned.
  - `./client/testing`'s `makeServerFixture` takes `apiKeyClientAttributes`, passed to `Http.make`.
- cc2caa7: `DELETE /identifiers/:id` needs a session signed in within five minutes, tells the removed address or number (purpose `identifier-removed`, through the `EmailSender` or `SmsSender` in context), and no longer lets two concurrent removals leave an account with no identifier. The first proof of an email address now also removes the account's verified phone numbers. Phone numbers are E.164 by default: the new `Normalize.normalizePhoneNumber`, the default for `PhoneOtpConfig` and `AdminConfig`, refuses any other spelling (`InvalidInputError` from `PhoneOtpService`, `400` over HTTP).
- 055a0ff: Keep an impersonation from outliving itself. `POST /tokens`, `GET /oauth2/authorize` (when it would issue a code) and `POST /oauth2/consent` now answer `403` to an impersonation session, and `JwtService.sign`, `OidcProviderService.authorize` and `OidcProviderService.consent` refuse one in context with `ImpersonationForbiddenError` (their error types widen). The HTTP tier now provides the resolved session as `CurrentSession` to the services it calls, so their own `Impersonation.guardCurrentSession` checks see it.
  
  An impersonation session records the administrator's own session (`impersonatorSessionId`) and ends with it: signing out, a ban, removal, or a demotion through `AdminService.setRole` (which now revokes the sessions of a user it takes admin standing from) ends the impersonation too. `impersonatedBy`, `impersonationExpiresAt` and `impersonatorSessionId` join `SESSION_ISSUANCE_ATTRIBUTES`, so `setSessionAttributes` can no longer change or clear them.
- 36a0fa3: `JwtService` signs with `ES384` and `PS256` as well as `ES256` and `EdDSA` (`JwtConfig.algorithm`, `JWT_ALGORITHM`). The new `JWT_ALGORITHMS` lists them, and `JwtService.verify` accepts a token from any stored key in any of them, so switching algorithms and rotating keeps earlier tokens valid. `RemoteJwksVerifier` accepts `PS256` and `ES384` by default, and an OAuth or OIDC `id_token` may now be signed with either. ES256 stays the default.
- 552f6b8: Lock down device-grant (machine) sessions. The HTTP tier now refuses a machine-class session with `403` on every route except reading the current session, signing out, and `POST /api-keys` when the grant carries `API_KEY_CREATE_SCOPE`; before, it was refused only on the two API-key routes, so a device session could approve another device request (widening its own scopes), reach the admin surface, mint JWTs and drive the OIDC provider. Endpoints that can now answer `403` declare it in the contract.
  
  `DeviceAuthorizationService.approve(userCode, approver)` now takes the approving session instead of a user id (breaking), and refuses an impersonation (`ImpersonationForbiddenError`) and a machine-class session (the new `InteractiveSessionRequiredError`, code `INTERACTIVE_SESSION_REQUIRED`), so an impersonator cannot mint a session that outlives the impersonation. `changePassword` (for an account without a password) and `requestEmailChange` no longer accept a machine session as the recent sign-in that proves the caller.
- ccfee2e: **Breaking:** an OAuth link now needs a link state. Start it with `OAuthService.generateAuthorizationUrl(provider, { linkUserId })`: `linkAccount` accepts only a state started for the same user, `handleCallback`'s `linkToUserId` needs one too, and `signInWithCallback` refuses one, so a state someone else started can't attach their provider account to yours. `OAuthState` gains `linkUserId`, which a custom `OAuthStateStore` must persist; `./sql` keeps it in a new `auth_oauth_state_links` table (run `migrate`), which `purgeExpired` sweeps with the states.
  
  `signInWithCallback` and `handleCallback` take the provider whose redirect URI the callback arrived on and the callback's RFC 9207 `iss` (`CallbackBinding`), and `linkAccount` takes `iss`: a callback whose state belongs to another provider, or whose `iss` is not the provider's `issuer`, fails before the code is exchanged, which stops an IdP mix-up. Give each provider its own redirect URI and pass it.
- 245637d: **Breaking:** OAuth client hardening.
  
  - `verifyIdToken` requires `issuer` (a string or a list) and `audience`; it refuses a future `nbf`, a token for several audiences that does not name the client as `azp`, and an `azp` naming another client.
  - `profile()` drops the raw `email` and `email_verified` and sets them only from its mapped fields, so a raw `email_verified` no longer reaches auto-linking. `DropboxProvider` and `SlackProvider` now read their own `email_verified`.
  - `SlackProvider` keys an account on `<team_id>:<sub>` (a Slack user id is unique only within its workspace). Slack accounts linked before this have the old id and will not match: users sign in again and are matched by verified email as for a new link.
  - `discoverOAuthEndpoints` requires the document's `issuer` to equal the URL it was fetched from and every endpoint to be `https:`.
  - `generateAuthorizationUrl` no longer returns `codeVerifier`; the callback derives it from the state again.
  - A provider name such as `constructor` is "provider not found", not a defect.
  - The `encryptTokens` doc now says what the code does: tokens are always sealed, by default under the root secret.
- c944324: The OIDC provider now issues DPoP-bound access tokens (RFC 9449) when an `OidcJwtReplayStore` is provided. A token request carrying a `DPoP` proof gets `token_type: "DPoP"` and an access token that `userinfo` accepts only under the `DPoP` scheme with a fresh proof by the same key (`userinfo` takes an optional `OidcTokenPresentation`); a public client's refresh token is bound too. Clients can register `dpop_bound_access_tokens` (trusted clients `dpopBoundAccessTokens`) to be refused tokens without a proof, and discovery advertises `dpop_signing_alg_values_supported`. `OidcToken` gains `jkt` and `OidcClient` `dpopBoundAccessTokens`, which a custom store must round-trip; `OidcTokenResult.tokenType` widens to `"Bearer" | "DPoP"`.
- 416658e: The OIDC provider now accepts `private_key_jwt` client authentication (RFC 7523) at the token and revocation endpoints. Providing an `OidcJwtReplayStore` (`memoryOidcJwtReplayStore()` for one instance) turns it on: a client registers `jwks` or a `jwks_uri` (fetched through the outbound client when an `HttpClient` is provided) and authenticates with a signed `client_assertion` (RS256, ES256 or EdDSA), whose `jti` is spent once. Trusted clients take `jwks` too. A `private_key_jwt` client is never let in without its assertion. `OIDC_TOKEN_ENDPOINT_AUTH_METHODS` gains `private_key_jwt`, which discovery advertises, with the signing algorithms, only while the store is provided.
- fd27251: Harden the OIDC provider.
  
  **Breaking:** `OidcProviderConfig.requirePKCE` now defaults to `true`, so every client must send an `S256` `code_challenge` unless the config sets `requirePKCE: false` (native clients always need one). A `code_verifier` presented for a code issued without a challenge is refused with `invalid_grant`, closing the PKCE downgrade (RFC 9700 §4.8.2).
  
  A replayed authorization code is refused and revokes every token the first exchange issued, refresh and access tokens alike (RFC 6749 §4.1.2), across instances.
  
  `updateClient` validates `redirectUris` as `registerClient` does (non-empty, `https` or loopback `http`), and both refuse a redirect URI with a fragment. The HTTP payloads accept at most 32 redirect URIs (`MAX_REDIRECT_URIS`).
  
  The consent redirect carries `redirect_uri` and, for a dynamically registered client, `dynamic_client=true`; a consent page should show the redirect host, since `client_name` is the client's own choice.
  
  `DeviceAuthorizationService.layer` dies with `DeviceUserCodeConfigError` when `userCodeAlphabet` is not distinct characters from `A-Z0-9` or `userCodeLength` gives under 32 bits (`MIN_USER_CODE_BITS`).
- 490f2e0: The OIDC provider can restrict access tokens to one protected resource (RFC 8707). `OidcProviderConfig.resources` lists the resources (an MCP server's URL, say); a `resource` on the authorization or token request then restricts the tokens to it, a refresh keeps it, and an unlisted one is `invalid_target`. The new `verifyAccessToken(token, { resource, method, url, presentation })` checks a token at its resource, DPoP-bound tokens included, and userinfo refuses a token restricted to another resource. Without `resources`, `resource` is ignored as before. `OidcToken` gains `audience` and `OidcAuthorizationCode` `resource`, which a custom store must round-trip; the layer dies with `OidcProviderConfigError` when a listed resource is not an absolute URI.
- bea0304: The OIDC provider now serves RFC 7009 token revocation. `OidcProviderService.revoke` ends an access or refresh token the authenticated client holds, and its whole grant family with it, and `POST /oauth2/revoke` exposes it in the RFC tier (form-encoded or JSON, client credentials in the body or a Basic header, `200` with an empty body). An unknown token, or one issued to another client, answers the same `200` and revokes nothing. Both metadata documents advertise `revocation_endpoint` and `revocation_endpoint_auth_methods_supported`. The endpoint is `no-store`, exempt from the Origin gate like the token endpoint, and limited by a default rule of 60 requests a minute per address.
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
- 612c5e1: Absence is an `Option` in more of the public API (breaking):
  
  - `ClientIP.ClientIP`'s `ip` is `Option<string>`, and `resolveClientIP`, `parseIpLiteral`, `canonicalIPv6`, `expandIPv6`, `ipv4ToUint32` and `ipv6ToBigInt` answer `Option` instead of `undefined`. Provide the service as `{ ip: Option.some("203.0.113.7") }`.
  - `Guard`: `decideRole` and `decideOwnerOrRole` take the viewer as `Option<User>` (and the owner id as `Option<string>`); `roleCapabilities` and `ownedCapabilities` take `Option<User>`, and `ownedCapabilities`' owner accessor answers `Option<string>`.
  - `SessionContext.layer` and `toOption` take a session or an `Option` of one, and `viewerLayer` a user or an `Option` of one; `null` and `undefined` are no longer accepted. Wrap a framework's nullable value with `Option.fromNullishOr`.
  - `@thomasfosterau/effect-auth/testing`: `runAs`, `layerAs`, `runAsViewer` and `viewerLayerAs` take `Option.none()` for an anonymous caller instead of `null`, and `GuardExpectations` cases carry `Option<User>`.
  - `Cipher.derToP1363` answers `Option<Uint8Array>`.
- a42b9e3: Organization, SCIM and SSO connection records now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`.
  
  Breaking: these fields change type from `number` to `DateTime.Utc`.
  
  - `Organization.createdAt`; `Member.createdAt`; `Invitation.createdAt` / `expiresAt` / `sentAt`; `Team.createdAt` / `updatedAt`; `TeamMember.createdAt`; `OrgRole.createdAt` / `updatedAt`; `OrganizationDomain.createdAt` / `verifiedAt`.
  - `ScimConnection.createdAt` / `lastUsedAt`; `ScimUserResource` and `ScimGroupResource` `createdAt` / `updatedAt`.
  - `OidcSsoProvider.createdAt` and `SamlSsoProvider.createdAt`.
  
  A store implemented outside this package converts at its boundary (`DateTime.makeUnsafe(ms)` in, `DateTime.toEpochMillis` out). Stored data and wire formats are unchanged: `./sql` and the drizzle stores keep their columns, the JSON:API resources keep epoch milliseconds, and SCIM `meta` keeps its ISO timestamps.
- b924505: One-time codes are 8 characters by default, and sign-in codes can be bound to their requester:
  
  - `EmailOtpConfig.otpLength` and `PhoneOtpConfig.otpLength` default to 8 (was 6). Email `"sign-in"` and `"forget-password"` codes are drawn from a base32 alphabet without `I`, `O`, `0` and `1` (40 bits); `"email-verification"` and phone codes stay digits. The new `alphabet` option (`"digits"` or `"base32"`) picks one for every purpose. Verification ignores case, spaces and hyphens. Update email and SMS templates and any input that accepted only six digits.
  - `requesterBinding` (off by default) binds each email `"sign-in"` / `"forget-password"` code and each phone `sign-in` code to the request that asked for it: `send` now answers `{ attemptId: Option<string> }` (was `void`), and the code redeems only beside it (`signIn`'s `attemptId` option, and `EmailOtpService.check`'s new `options.attemptId`; `ReauthenticationProof`'s email-otp proof carries it too). The HTTP tier keeps it in an `HttpOnly` cookie (`<session cookie>_otp_email`, `_otp_phone`) set by `POST /otp-challenges` and read by `POST /sessions` and `POST /reauthentications`.
  - `otpChallengesGroupLayer` is now a function taking the cookie config, like the other group layers: call `otpChallengesGroupLayer(config, multiSession)`.
  - A custom `EmailOtpService` or `PhoneOtpService` implementation returns `{ attemptId: Option.none() }` from `send`.
- bac4dbb: Passkeys verify the user and are discoverable by default. `WebAuthnConfig.userVerification` and `residentKey` now default to `"required"` (was `"preferred"` and unset), and a registration under `"required"` asks the authenticator for `credProtect` (`userVerificationRequired`, not enforced). This is breaking for apps that register security keys without a PIN as a second factor: set `userVerification: "preferred"` and `residentKey: "preferred"` to keep the old behaviour. A sign-in whose signature counter does not advance now succeeds with a logged warning and a count on the new `effect_auth_webauthn_counter_regressions_total` metric, never moving the stored counter back; `onCounterRegression: "refuse"` restores the old refusal. A user may hold at most `maxCredentialsPerUser` passkeys (default 10, `false` for no limit), refused with the new `PasskeyLimitError` (`PASSKEY_LIMIT_REACHED`, `409` over HTTP). `aaguidName` names a new passkey from its AAGUID, RS256 keys must use the exponent 65537, and `./client/testing`'s server fixture takes a `webAuthn` option.
- 771f991: Passkeys over HTTP. `Http.make` serves `POST /passkey-registrations`, `GET`/`POST /passkeys`, `PATCH`/`DELETE /passkeys/:id` and `POST /passkey-sign-ins` when `WebAuthnService` (and, for sign-in, the new `MultiFactor.PasskeySignInService`) is mounted, and `POST /sessions` takes a `passkey` credential. A user-verified passkey sign-in skips the second-factor gate by default (`PasskeySignInConfig.userVerifiedSkipsSecondFactor`). `POST /passkey-sign-ins` has a default per-address rate rule. The browser client gains `passkeys.{list,register,rename,delete,signIn,isConditionalMediationAvailable}`, with conditional mediation and an `AbortSignal`, a `credentials` option and `PasskeyError`; `./client/testing` adds `makeSoftAuthenticator`, `FIXTURE_ORIGIN` and a `passkeys` fixture option; `./testing`'s stores gain `memoryChallengeStore`. `WebAuthnService`'s registration challenge now carries `rp`, `user` and `timeout`, and its authentication challenge is an `AuthenticationChallenge` with `rpId`, `userVerification`, `timeout` and `allowCredentials`; the unchanged defaults are exported as `WEBAUTHN_DEFAULTS`. `AuthClientError.code` now reads the domain code the server sends in the error's `meta` (`REAUTHENTICATION_REQUIRED`, `ACCOUNT_NOT_VERIFIED`), so `isReauthenticationRequired` recognises the server's refusals. The Svelte package adds `PasskeySignInForm` and `PasskeyRegistrationForm`.
- 0880509: Passwords are NFC-normalised and new ones meet a stricter default policy.
  
  - Every built-in hasher (PBKDF2, scrypt, Argon2id, and effect-auth-argon2's) hashes the Unicode NFC form of a password, through the new `Password.normalizingHasher`. `verify` tries the NFC form, then the form as typed, so hashes written before still verify; the password sign-ins then replace such a hash. `PasswordHasher` and `MultiAlgorithmVerifier` gain an optional `check` (`{ valid, rehash }`), and `Password.checkPassword` and `Password.normalizePassword` are new.
  - **Breaking:** the default minimum length of a new password (sign-up, change, set, reset) is 15, or 8 for an account the `SecondFactorGate` requires a second factor of, judged when the password is set; it was 8 for every account. `minPasswordLength` also accepts `{ withSecondFactor, withoutSecondFactor }`; a number still applies to every account. Existing passwords keep verifying.
  - **Breaking:** lengths count Unicode code points of the NFC form, not UTF-16 code units.
  - **Breaking:** a new password that starts or ends with whitespace is refused (`PasswordPolicyError` with code `PASSWORD_SURROUNDING_WHITESPACE`; `PasswordResetError` from `resetPassword`), never trimmed. `rejectSurroundingWhitespace: false` turns it off.
  - `resetPassword` checks the new password once the token's account is known, and a refusal no longer spends the token.
- 68864c2: Pepper password hashes, opt-in. `Password.pepperedHasher(inner)` and `Password.pepperedHasherLayer(inner)` wrap any `PasswordHasher` so it hashes an HMAC-SHA256 of the password under a key derived from the root secret (the new `password-pepper` purpose), and store `$pepper-v1$<key id>$<inner hash>`. A hash without the prefix still verifies through the inner hasher and is peppered on the next sign-in; a hash peppered under a secret in `AUTH_SECRET_PREVIOUS` verifies and is re-peppered under the current one. `RootSecret` exports `passwordPepperKeys`.
- 45015cc: Per-account token buckets, on by default. `Hooks.Default` now draws every password and second-factor attempt from a bucket per account, and every email and phone OTP guess from a bucket per address (capacity 5, one token a minute), before any plugin runs; an empty bucket is `RateLimitError` (`429`). The default buckets live in the process, except that `Http.make` keeps them in its `RateLimiter` when `services` has one (`Hooks.AuthenticationBucketStore`); `Hooks.layerRateLimited` keeps them in the `RateLimitStore` anywhere, `Hooks.layer` tunes them and `Hooks.Unthrottled` turns them off. `RateLimiter.takeToken` and the pure `takeFromBucket` are new.
  
  The email and phone OTP send backoff is gone: knowing an address no longer holds its owner's codes back for up to a day. `backoff` is deprecated and ignored, and the OTP stores' failure budgets are no longer written.
  
  Breaking for custom stores: `RateLimitStore` gains `takeToken` (`Testing.tokenBucketStoreConformance` checks it). `./sql` and drizzle keep buckets in the existing rate-limit table, so there is no migration.
- 377a266: Policies can ask how and when the caller proved who they are. `Authorizer.authorize` / `check` (and `Protected.protectedField`) now merge the session's last proof into the decision context as `authenticationMethods` (a string array), `authenticatedAt` (epoch milliseconds) and `authenticationAge` (milliseconds since the proof, read from the `Clock`), so a stored policy can say "a passkey within the last 15 minutes". They come from the new `Authorizer.CurrentAuthentication` reference, which the session middlewares and `SessionContext.authenticatedLayer` provide from the session (`Types.holderAuthentication`); a machine credential, an impersonation and a caller with no session carry none, so a permit that reads them grants nothing. `Authorizer.provideAuthentication` provides one by hand.
  
  Breaking: those three context keys are the authorizer's alone. A call site's `context.authenticationMethods`, `authenticatedAt` or `authenticationAge` is now dropped.
  
  `Types.sessionAuthentication` / `holderAuthentication` are new; `Reauthentication.Authentication` is now an alias of `Types.SessionAuthentication`.
- b5e9808: Policy conditions gain the set operators `Condition.containsAll` and `Condition.containsAny` (Cedar's `containsAll` / `containsAny`), so "the principal holds every compartment on the resource" is one condition rather than one forbid per compartment. Both need two arrays and otherwise error, so they fail closed.
  
  Read scopes now compile array checks. A binding declares an array attribute as `{ array: kind }`, and `contains`, `containsAll` and `containsAny` between it and a known set compile to the new `ReadScope.ArrayOp` predicate (`containsAll`, `containsAny`, `within`); `contains` of a scalar column in a known list compiles to equality with one of its values. `ReadScope.matches` reads array rows. `./sql`'s `readScopeWhere` renders array tests over JSON-array columns (`jsonb` `@>` on PostgreSQL, `json_each` on SQLite and D1), and effect-auth-drizzle adds `ReadScopeFilter.readScopeFilter`, which renders any compiled read scope for PostgreSQL, SQLite or MySQL.
  
  Type changes for exhaustive consumers: `Condition.Condition`, `ReadScope.Predicate` and `ReadScope.AttributeKind` each gain a member, and `ReadScope.Row` admits arrays.
- 3e52af5: Passkeys can now be post-quantum. `WebAuthnService` offers ML-DSA-65, ML-DSA-44 and ML-DSA-87 (RFC 9964; COSE -49, -48, -50) ahead of ES256, RS256 and EdDSA wherever the runtime can verify them (Node 24.7 or later, or Cloudflare Workers with the `webcrypto_modern_algorithms` flag), and verifies them at sign-in; `postQuantum: false` turns this off. A registration may now use only an algorithm the service offered. `Cipher` gains `mlDsaPublicKeyToSpkiDer` and `supportsMlDsa`, and `SpkiAlgorithm` the ML-DSA names. The `effect` peer of every package is now `^4.2.0`, the first release with ML-DSA in `effect/crypto`.
- d0428c9: Move TOTP secrets to the current `AUTH_SECRET` after a rotation. A successful TOTP sign-in whose secret opened under a previous secret (or in an older format) reseals it under the current one, so the previous secret can be dropped once every active user has signed in. `Cipher.SecretSealer` gains an optional `openWithStatus` (`secretSealer` implements it), and `MultiFactorStore` a required `resealSecret(userId, expected, secret)`, a compare-and-set on the stored secret of a verified enrolment; `./sql` and `Testing.memoryMultiFactorStore` implement it and `multiFactorStoreConformance` pins it.
- fc22e68: `Permission.parsePermission` and `MultiFactor.generateOtpUri` return a `Result` instead of throwing. `parsePermission` answers `Result<PermissionRef, InvalidPermissionStringError>` and `generateOtpUri` answers `Result<string, OtpUriError>`; both error classes are now exported. Callers that caught the throw unwrap the `Result` instead, for example with `Result.getOrThrow` or, inside an Effect, `Effect.fromResult`. The WebAuthn codec the passkey ceremonies use returns `Result`s too, with no change to what it accepts or refuses.
- be7cc0d: Rotate `AUTH_SECRET` and the JWT signing key without downtime.
  
  `RootSecret.layer(secret, { previous })` and `AUTH_SECRET_PREVIOUS` (newest first, comma-separated) list the secrets the current one replaced. Everything is still sealed, signed and peppered under the current secret; TOTP secrets, OAuth provider tokens, SSO client secrets and JWT private keys sealed under a previous one keep opening, and OTPs and backup codes peppered under one keep matching, until it is dropped from the list. `RootSecret` gains an optional `previousKeys`, `Cipher.secretSealer` an optional `previousKeys`, and `RootSecret` exports `pepperCandidates` and `pepperMatcher`.
  
  `JwtService.rotateKey` stores a new signing key and retires the active one. `JwtKeyPair` gains an optional `retiredAt`, and `JwtKeyStore` a required `retire(id, retiredAt)`; `getActive` answers the newest key that is not retired. A retired key verifies, and stays in the JWKS, until `retiredAt` plus `expiresIn` and the clock-skew leeway, then leaves both. `Testing.memoryJwtKeyStore` implements it.
- bcc01b1: Check pinned SAML IdP certificates when a connection is registered or rotated (OWASP SAML cheat sheet). `SsoService.registerSamlProvider` and `updateProvider` now refuse an `idpCertificates` entry that does not parse as a PEM certificate, PEM public key or bare base64 certificate, an RSA key under 2048 bits, and a CA certificate. They log a warning for a certificate whose `keyUsage` lacks `digitalSignature` or whose `notAfter` is past or within 30 days. `Sso.samlCertificateWarnings` lists those warnings, and the `sso-providers` resource carries them as `certificateWarnings` on a SAML connection. Verification is unchanged: a pinned key is trusted as pinned, and existing connections keep working.
- 230fa75: Harden SAML response checks. `./saml`'s verifier now refuses, before node-saml parses anything, a `SAMLResponse` that is not well-formed XML, nests elements more than 64 deep, carries a `DOCTYPE` or uses an entity other than the five predefined ones: node-saml's parser recovers from each error in superlinear time, so a malformed 48 KB body blocked the event loop for seconds on the unauthenticated ACS. It also now requires a bearer `SubjectConfirmation` with a `Recipient` and a `NotOnOrAfter`, and a `Destination` on the `Response`, where it used to check them only when present; an IdP that omits them is refused. An email attribute naming more than one address is refused rather than returned as an array, and a non-text one is ignored rather than a defect.
  
  `SsoService` keys its `SamlReplayStore` records with the new `samlReplayKey` (an `AuthnRequest` by its connection, an `Assertion` by its verified issuer), so a response naming a spent assertion's id, or another connection's request, as its `InResponseTo` can no longer delete that record. Records written before the upgrade are not found under the new keys: SAML sign-ins started in the few minutes before the deploy must be restarted.
- f6253a5: SCIM `createUser` (`POST /Users`) now adopts an account that signed up itself with an address on one of the organization's verified domains and never verified it, instead of answering `409 uniqueness`. It runs the address's first proof (password, other credentials and sessions removed, address verified), then writes the IdP's profile, stamps the account as provisioned and adds it to the organization. Adoption needs an `EmailPasswordStore` in the `ScimService`'s context; without one the answer stays `409`. An address the holder verified is still a conflict.
- d372b26: Second-factor hardening. `beginChallenge` now revokes the user's earlier pending challenges, so only the newest is redeemable. `confirmEnable` refuses an enrolment that is already verified (`MultiFactorAlreadyEnabledError`, `400` over HTTP) and fires `beforeAuthenticate` before checking its code. Enrolment confirmation and backup-code regeneration are compare-and-set store writes that never undo a concurrent spend or recreate a deleted enrolment. The password checks in MFA enrolment, disable and backup-code regeneration, `changePassword` and account re-authentication fire `beforeAuthenticate`, so account lockout, captcha and rate-limit plugins count them; those endpoints can now answer `429`.
  
  Breaking for custom stores: `PendingMultiFactorStore` gains `deleteByUserId`, and `MultiFactorStore` gains `confirm` and `replaceBackupCodes`. `./sql` adds an index on `auth_pending_multi_factor (user_id)` (run `migrate`).
- a17430d: Security notices. New observe-only hooks fire after a password change or first password (`afterChangePassword`), a second factor added, removed or regenerated (`afterMultiFactorChange`: TOTP, passkeys, backup codes) and a wrong, reused or late second-factor code after a correct first factor (`afterSecondFactorFailure`); a failing hook is logged and never fails the change. The new `SecurityNoticePlugin` emails each verified address of the account through the `EmailSender`, detached, under the purposes `security-notice:password-reset`, `password-changed`, `multi-factor-changed` and `second-factor-failed`, which the built-in renderer covers. No notice carries a token, and failure notices are spaced by `secondFactorFailureCooldown` (default an hour).
- 2d47a9b: Cap a user's concurrent sessions with `SessionConfig.maxSessionsPerUser` (`{ max, policy, machine, impersonation }`). Past the cap, `SessionService.createSession` evicts the user's oldest live sessions (`policy: "evictOldest"`, the default) and fires the new `afterSessionEvicted` hook for each, which `AuditPlugin` logs as `session_expired`, or refuses the sign-in with `SessionLimitError` (`SESSION_LIMIT_REACHED`, `403` over HTTP) under `policy: "refuse"`. Interactive, machine and impersonation sessions are separate pools; machine and impersonation sessions are exempt unless set to `"capped"`. The cap needs a store with the new optional `SessionStore.createWithinLimit`, which decides and writes in one atomic step: the memory store and `./sql` implement it (in a transaction holding the user's row), and the layer dies with `SessionConfigError` on a store without it or a `max` that is not a positive integer. `SessionStore.planSessionLimit` is the decision as a pure function, and `sessionStoreConformance` checks the new method when a store has it.
  
  On D1, `effect-auth-alchemy-cloudflare`'s `Storage.layer` offers its `SessionStore` without `createWithinLimit`, since a D1 batch cannot read and write atomically, so the cap is refused at build there.
- 62263e2: Sessions record where they were issued, coarsely, under the new `clientContext` issuance attribute: the browser and OS family, a keyed digest of the /24 or /64 network and the country, never a raw address or a full user agent (`ClientContext`, `ClientIP.networkPrefix`, `RootSecret.networkHasher` with a new `client-network` purpose). `Http.make` takes a `clientGeo` country source (`ClientContext.cloudflareCountry`, `ClientContext.countryHeader`), and the new `SessionGeoBindingPlugin` refuses a session presented from another country than it was issued in, with `SessionLocationChangedError` (`401` over HTTP). `HookError` gains that error. The `./client/testing` fixture takes `hooks` and `clientGeo`.
- dbbb582: Bind the library's own sessions to a client key with DPoP (RFC 9449). With `Http.make`'s new `sessionDpop` option (off by default) and an `OidcJwtReplayStore` in `services`, a sign-in or device-token request carrying a `DPoP` proof gets a session bound to the proof's key (`Types.DPOP_JKT_ATTRIBUTE`), and the device grant answers `token_type: "DPoP"`. A bound session then validates only as `Authorization: DPoP <token>` with a fresh proof by that key on each request; a bearer or cookie presentation, another key, a missing or replayed proof are refused, and the session cookie cache never snapshots it. `sessionDpop: { origin }` sets the public origin a proof's `htu` is checked against behind a proxy. The new `SessionBinding` module (`verifyDpopProof`, `PresentedDpopKey`, `requirePresentedKey`, `boundKey`) lets a host that serves the HTTP groups itself do the same. The server fixture in `./client/testing` takes a `sessionDpop` option.
- 5c872b0: `SessionConfig.sessionExpiresIn.updateAge` now defaults to `min(idlePeriod / 2, 1 day)` instead of `0`, so `validateSession` writes the refreshed session to the store at most once per window rather than on every request. Expiry and the idle timeout are still checked on every call, but `lastActivityAt` moves at most once per window, and the idle timeout counts from the last write. Set `updateAge: 0` to keep writing on every request.
- e8a6569: Users, sessions and identifiers now hold their instants as `DateTime.Utc` rather than `Date`, read from `Clock` through `DateTime.now`. This finishes moving every record instant in the core to `DateTime.Utc`.
  
  Breaking: these fields and arguments change type from `Date` to `DateTime.Utc`.
  
  - `Types.User.createdAt` / `updatedAt`; `Types.Session.expiresAt` / `createdAt` / `lastActivityAt`; `Identifier.verifiedAt` / `createdAt`, the `verifiedAt` that `IdentifierStore.setVerified` takes, and `NewUserIdentifier.verifiedAt`.
  - `UserProfileUpdate.updatedAt`, `UserAttributesUpdate.updatedAt`, `SessionTouch.lastActivityAt` / `expiresAt` and `SessionLimit.now`.
  - `AccountActivityStore`'s `recordSignIn` instant, `lastSignIn` result, `IdleAccountQuery.before` and `IdleAccount.lastSignInAt`.
  - `TemplateLink.createdAt` and `makeLink`'s `now`, `ClientCertificateIdentity.notAfter`, `CloudflareAccessIdentity.issuedAt` / `expiresAt`, the impersonation hooks' `expiresAt`, `Testing.fixtureEpoch`, `Testing.sessionFor`'s `now` and `RunAs`'s `toUser` `now`.
  
  A store implemented outside these packages converts at its boundary (`DateTime.makeUnsafe(ms)` or `DateTime.fromDateUnsafe(date)` in, `DateTime.toEpochMillis` or `DateTime.toDateUtc` out). Stored data and wire formats are unchanged: `./sql`, the key-value stores and the drizzle stores keep their columns, and the `users`, `sessions`, `identifiers` and `second-factor-challenges` resources keep epoch milliseconds, now decoded to `DateTime.Utc` (`RemoteSession` included).
- 31268f5: Under the `cnsa2` crypto profile, the root secret's keys are HKDF-SHA384 (info `effect-auth/<purpose>/v2`) and the keyed hashes HMAC-SHA384: sealed secrets are written `v3.`, the OTP and backup-code pepper `sha384:<hex>`, the password pepper `$pepper-v2$`, and trusted-device cookies `v2.`; JWT private keys and audit checkpoints are keyed under the new keys. Everything keyed before still opens, matches or verifies, so switching needs no migration. `RootSecret` gains an optional `sha384` member (required for `cnsa2`), `keySets`, `deriveKeyIn` and `KeySuite`; `Cipher.secretSealer` takes `sha384` and `sealIn`; `SessionCacheConfig.hmac: "sha384"` signs the cookie cache with HMAC-SHA384; `Cipher.hmac` accepts `"sha384"`; and `cnsa2` now accepts `Password.pepperedHasher` over PBKDF2-SHA512. Other profiles are unchanged.
- 527ed92: Under the `cnsa2` crypto profile, bearer tokens (session ids, reset, verification and magic links, one-time tokens, API keys, OIDC codes and tokens, device codes and OAuth states) are stored as SHA-384 digests, written `sha384:<hex>`. Each lookup tries the SHA-384 digest and then the SHA-256 one, so tokens issued before the switch keep working. Other profiles are unchanged. New `TokenHash` helpers: `tokenDigests`, `allTokenDigests`, `findByDigest`, `lookupByToken`, `locateByToken`, `atStoredDigest`, `storedDigest`, `digestMatches`, `tokenMatcher`, `digestSuite` and `sha256TokenHasher`. `SessionCookieCache.decodeSessionCacheCookie` accepts a list of session ids.
- 1986afa: Signing out over HTTP (`DELETE /sessions/current`, or `DELETE /sessions/:id` naming the caller's own session) now answers `Clear-Site-Data: "cache", "cookies", "storage"`, so cached pages and client storage do not outlive the session on a shared device. `Http.make`'s new `signOutClearSiteData` option narrows the list or turns it off (`false`); under `multiSession`, `"cookies"` is never sent, so the device's other accounts stay signed in. The exported group layers read the `SignOutClearSiteData` reference (default `DEFAULT_SIGN_OUT_CLEAR_SITE_DATA`).
  
  The endpoints that redeem a token from an emailed link (magic-link sign-in, email verification, password reset, email change, account deletion and invitation answers) now answer `Referrer-Policy: no-referrer`.
- 65b7a71: Add a `Signer` seam (`./Signer`, `Auth.Signer`) so JWT and OIDC `id_token` signing keys can stay in a KMS or HSM. `JwtService.layerWithSigner(config)` signs through the `Signer.Signer` in context (`activeKey`, `keys`, `sign(keyId, signingInput)`, `rotate`) and verifies against its public keys; `JwtService.layer` is unchanged and uses `Jwt.keyStoreSigner`, the `JwtKeyStore`-backed default. `Signer.ecdsaDerToJose` converts the DER ECDSA signatures KMS APIs return, `Signer.fromPrivateKeys` wraps keys already in the process, and `RootSecret.layerEffect` takes the root secret from an effect (a secret manager or KMS) at layer build.
  
  Breaking: `JwtService.rotateKey` now answers the new key as a `Signer.SignerKey` (`id`, `algorithm`, `publicKey`, `retiredAt?`) rather than a `JwtKeyPair`, and `Jwt.makeWithSigner` joins `Jwt.make`.
- 8d37eee: The single-use token and challenge records now hold their instants as `DateTime.Utc` rather than epoch milliseconds, read from `Clock` through `DateTime.now`, so `TestClock` drives them.
  
  Breaking: these fields change type from `number` to `DateTime.Utc`.
  
  - `createdAt` / `expiresAt` on `MagicLinkToken`, `PasswordResetToken`, `EmailVerification`, `OneTimeTokenRecord`, `AccountToken`, `EmailOtpRecord`, `PhoneOtpRecord`, `OtpSecondFactorRecord`, `PendingMultiFactor`, `OAuthState` and `TrustedDeviceRecord`.
  - `expiresAt` on `WebAuthnChallenge`, the registration and authentication challenges, `MultiFactorChallenge`, `SecondFactorChallenge`, `GoogleOneTapNonceEntry` (and `GoogleOneTapNonceStore.create`'s second argument), and the results of `EmailVerificationService.createVerification` / `resendVerification`, `AccountManagementService`'s requests and `TrustedDeviceService.issue`.
  - `OtpFailures.lastFailureAt`, and the `at` of the OTP stores' `recordFailure`.
  
  A store implemented outside this package converts at its boundary (`DateTime.makeUnsafe(millis)` in, `DateTime.toEpochMillis` out). What is stored does not change: `./sql` columns and `KeyValueStore` records keep epoch milliseconds, and the wire formats keep their numbers. Sessions, users and the credential records (API keys, passkeys, OAuth accounts, the multi-factor enrolment) are unchanged here.
- 83ad5e1: Add smartcard (PIV/CAC) sign-in with an X.509 client certificate forwarded by the TLS-terminating proxy (`./ClientCertificate`, `./ClientCertificateStore`):
  
  - `ClientCertificateVerifier` validates the forwarded chain to configured trust anchors on any runtime (Workers included): signatures under the crypto profile's algorithms, validity, basic constraints and path length, key usage, extended key usage, accepted certificate policies, and revocation through an offline CRL set (static or loaded per verification, with an optional grace period) or the application's own check. It refuses what it cannot judge: name constraints, other unread critical extensions, indirect and reason-partitioned CRLs, RSASSA-PSS and SHA-1. The header is believed only with the proxy's shared secret (`forwarded.proxySecret`) or an explicit `forwarded.trustNetwork`; nginx and AWS ALB PEM headers and Envoy's `x-forwarded-client-cert` are read.
  - `ClientCertificateSignInService` maps a certificate to a user by a stored binding (fingerprint, FASC-N, card UUID or UPN, in `ClientCertificateStore`) or a verified email identifier, fires `beforeAuthenticate` with the new `"client-certificate"` method, and signs in through the second-factor gate (`satisfiesSecondFactor` for PIV Authentication keys). `enroll` binds a card as a credential enrolment (verified account, no impersonation, recent session).
  - `POST /sessions` takes a `client-certificate` credential (`404` unless the service is mounted, one `401` for any refusal), and the browser client has `signInClientCertificate`.
  - A `phishingResistantOnly` account may now sign in or step up with a smartcard as well as a passkey; the first proof of an address and user deletion remove the account's certificate bindings; `AccountLockoutPlugin` exempts certificate attempts, as it does passkeys. `Testing.memoryClientCertificateStore` and `Testing.clientCertificateStoreConformance` cover the store.
- 642c508: SSO connection lifecycle:
  
  - `PATCH /sso-providers/:id` (admin-gated) rotates a connection's credentials over HTTP through `SsoService.updateProvider`: an OIDC `clientSecret`, or a SAML connection's whole `idpCertificates` set. The client gains `sso.update`.
  - `OrganizationService.deleteOrganization` now removes the organization's SSO and SCIM connections, where `SsoProviderStore` and `ScimConnectionStore` are provided, so no IdP keeps a binding to the deleted id.
- ad30bcb: OIDC SSO connections with a `userInfoEndpoint` and a `jwksEndpoint` now send a `nonce`, verify an `id_token` the IdP returns (signature, issuer, audience, expiry, nonce) and refuse a userinfo answer naming another subject. Where an `OAuthAccountStore` is provided, SSO links each OIDC subject to its user per connection: a linked subject signs in as its user after an address change, and a new subject cannot take over an account the connection already links to another. `OAuthProviderConfig` gains `verifyReturnedIdToken` for the same check on any provider with a userinfo endpoint.
- a705dc1: SSO and SCIM hardening:
  
  - An OIDC SSO connection's `clientSecret` reaches `SsoProviderStore` only sealed (`RootSecret.sealerFor("sso-client-secret")`, the connection id as associated data). A plaintext secret stored before still opens and is sealed by the next write. `Sso.make` now needs `Aead` and `Kdf`, which `SsoService.layer` provides.
  - `SsoProviderStore` gains required `update` and `delete`; `SsoService` gains `updateProvider` (rotate a client secret or a SAML connection's pinned certificates) and `deleteProvider`, and the HTTP tier `DELETE /sso-providers/:id` (admin-gated; `client.sso.remove`).
  - A `provisionedBy` stamp lets an organization's connection sign a user in only while that user is still an active member, and a SCIM token stops resolving once its organization is deleted.
  - SCIM `PATCH` `add emails` checks the domain before looking the address up, so an off-domain address answers `400 invalidValue` whether or not another tenant holds it.
  - `idpUrlPolicy` also refuses the IPv6 ranges that embed or reach IPv4 (6to4, Teredo, local-use NAT64) and the site-local, documentation and discard ranges. The OIDC `authorizationEndpoint` and the SAML `ssoUrl` are held to it at registration and at every sign-in, and a discovery document must name the issuer it was fetched for.
- 2d44c44: Add step-up re-authentication. Every sign-in now records its method in the session's `authenticationMethods` attribute, and the new `ReauthenticationService.reauthenticate` (`POST /reauthentications`, `client.reauthenticate`) lets a signed-in user prove who they are again with a password, a TOTP code, an emailed sign-in code or (service-level) a passkey, stamping `authenticatedAt` on the session. `Reauthentication.isRecent`, `requireRecent` and `guardRecentSession` read that proof, five minutes by default (`ReauthenticationMaxAge`).
  
  Passkey registration and removal, API-key creation, OAuth account linking and unlinking, and signing out other sessions (`DELETE /sessions/:id` of another session, `DELETE /sessions?filter[current]=false`) now need a session that proved its holder within that window, else `ReauthenticationRequiredError` (`403 REAUTHENTICATION_REQUIRED`). The existing recent-sign-in checks (`POST /api-keys`, `DELETE /identifiers/:id`, a passwordless email change or password set) accept a re-authentication too. `AuthClientError` carries the server's `code`, and `isReauthenticationRequired(error)` recognises the refusal. The Svelte package adds `ReauthenticateForm`.
- 934d5c7: Typed email addresses are checked before they are used. Sign-up, sign-in, the email OTP and magic-link sends, password reset, email change and `POST /email-verifications` now refuse an address with more or fewer than one `@`, or longer than 254 characters, with `InvalidInputError` (`400` over HTTP) naming the rule, so these methods' error channels gain `InvalidInputError`; an empty address at a send is now refused too instead of ignored. The new `Normalize.EmailPolicy` reference adds a `"strict"` policy (`Layer.succeed(EmailPolicy, "strict")`) that rewrites nothing: an address must be at most 100 characters with a local part of `[a-z0-9._+-]` and a dotted `[a-z0-9.-]` domain, or it is refused. `Normalize.checkEmail` and `parseEmail` expose the check.
- ff549cc: Add a tamper-evident audit trail (`./AuditLog`). `AuditLog` appends records to a SHA-256 hash chain over an `AuditStore`, signs a checkpoint of the head every `checkpointEvery` records and every `checkpointInterval` through an `AuditCheckpointSigner` (`layerSigner`: the `Signer`'s active asymmetric key, verified against its public JWKs; `layerRootSecret`: HMAC under the root secret's new `audit-checkpoint` key), and `verify` walks the chain and reports the first gap, broken link, edited record, bad checkpoint or truncated tail. Concurrent writers across processes keep one linear chain.
  
  `AuditLogPlugin` (`./Plugins`) logs what `AuditPlugin` logs and appends each event to the chain; with `strict: true` an append failure fails the audited operation instead of being logged. `auditAuthorizationDecisionTo(auditLog, options)` does the same for authorization denials. `./sql` adds `auth_audit_records` and `auth_audit_checkpoints` (insert-only) and `AuditStoreLayer`, which `layer` now includes; `./testing` adds `memoryAuditStore` and `auditStoreConformance`. `docs/OBSERVABILITY.md` shows the grants and triggers that make the tables append-only.
- 6420c89: User writes no longer undo a concurrent ban, demotion or SCIM deactivation. `UserServiceStore` and `ScimUserStore` gain `updateProfile` (only the named profile fields) and `updateAttributes` (only the named attribute keys, merged into the bag as it is when the write lands), and `UserService`, `AdminService`, `ScimService` and `AccountManagementService` write through them instead of writing back a user they read earlier. `ScimUserStore` drops `update`. Custom stores must implement both methods: `Auth.User.applyProfileUpdate` / `applyAttributesUpdate` are the contract as pure functions, `Testing.memoryUserUpdates` implements both over a map, and `Testing.userServiceStoreConformance` checks a store, concurrent writers included. The `./sql` and drizzle stores implement `updateAttributes` as a compare-and-set (on the bag's stored text, and on `updatedAt`, respectively), retried when another write landed first.
- 4f55917: `./testing`'s `testRootSecretLayer`, and so `memoryStores`, which provides it, now die with `TestingInProductionError` when `NODE_ENV` is `production` (read through the `ConfigProvider`, the environment by default), so the public test root secret can't back a production deployment by mistake.
- 9c60c55: Harden stored-hash parsing and configuration validation.
  
  - PBKDF2 `verify` refuses, before running the KDF, a stored digest outside 16 to 64 bytes, a salt outside 8 to 64 bytes and a stored hash longer than 512 characters; `needsRehash` reports such hashes. A substituted KDF that answers a key shorter than the stored digest no longer verifies.
  - Every lifetime option (`expiresIn`, `maxAge`, `pendingExpiresIn`, `invitationExpiresIn`, the OIDC provider's token lifetimes, the SSO and One Tap TTLs, `reauthenticationMaxAge`, `defaultExpiresIn`, `defaultBanExpiresIn`, …) is checked when its layer is built: a value that is not a finite, positive number of milliseconds (`NaN` from an unset `Number(env)`, `0`, a negative number) makes the build die with the new `Errors.LifetimeConfigError` naming the option. The session cache's `maxAge` may be `0`. A per-token `OneTimeTokenService.generate` `expiresIn` is checked too. Configurations that relied on a zero or negative lifetime must change.
  - `RootSecret` refuses a secret shorter than 32 bytes once surrounding whitespace is trimmed, or with fewer than eight distinct characters. `TrustedDeviceConfig.secret` gets the same minimum: a weaker one makes the layer build die with `TrustedDevice.TrustedDeviceConfigError`.
  - `RootSecret.layer(secret, { allowLegacyPlaintext: false })` (and `Cipher.secretSealer`'s option of the same name) refuses a stored TOTP secret, OAuth token or JWT private key that is neither sealed nor the override secret's legacy ciphertext, instead of reading it as plaintext. The default stays `true`, so existing deployments with unsealed rows keep working.
- 45cd5e6: An account enrols a credential only once it holds a verified identifier. `ApiKeyService.create`, `WebAuthnService.generateRegistrationChallenge`, `MultiFactorService.enable` and `OAuthService.linkAccount` fail with the new `UnverifiedAccountError` (code `ACCOUNT_NOT_VERIFIED`) for an account with no verified email, phone or username, and `POST /api-keys` and `POST /multi-factor-enrollments` answer `403`. This closes the pre-account-hijack class: someone who signs up with another person's address can no longer attach an API key, passkey, second factor or OAuth link before the owner proves the address. Apps without an `IdentifierStore` are unaffected.
  
  Breaking: with the default `requireEmailVerification: false`, a user who has not verified their email yet can no longer add these credentials. Ask them to verify first.
- b7da2b9: The session cookie cache's secret now follows the `AUTH_SECRET` rule (at least 32 bytes once trimmed and at least eight distinct characters), so a secret of one repeated character no longer starts. A per-feature override secret (`{ secret }` for OAuth tokens, TOTP secrets or JWT private keys, or `JWT_ENCRYPT_PRIVATE_KEY_SECRET`) that fails the same rule logs a warning at startup; it is not refused, since rows already sealed under it could not be read otherwise.
- eeddea7: feat(webauthn): verify attestation statements. `WebAuthnConfig.attestation` now accepts `"direct"`, `"enterprise"` and `"indirect"`, with the new `attestationTrust` (roots, or a FIDO MDS3 BLOB read offline with `MultiFactor.AuthenticatorMetadata.read`): every `packed`, `tpm`, `android-key`, `fido-u2f`, `apple` and `none` statement is verified and its certificate chain checked against those roots. A passkey records its attestation (`WebAuthnCredential.attestation`: format and trust level, `auth_webauthn_credential_attestations` in `./sql`, the `attestation` attribute of the `passkeys` resource), `authenticatorPolicy.requireAttestation` admits only anchored passkeys, and a model the metadata reports compromised is refused. Custom `CredentialStore`s must now persist `attestation` (`Testing.credentialStoreConformance` checks it).
- 36054f1: WebAuthn refuses extension outputs it did not ask for and gains an authenticator policy. A registration may carry only `credProtect`, an assertion no extension output at all, and authenticator data with bytes its flags do not announce is refused. `WebAuthnConfig.authenticatorPolicy` (`AuthenticatorPolicy`) refuses synced passkeys with `allowBackupEligible: false` and admits or refuses authenticator models with `allowedAaguids` / `deniedAaguids`, checked at registration and at every sign-in.

### Patch Changes

- 59fa706: The session cache and trusted-device cookies now name their signature scheme: `v1.<body>.<signature>`, with the HMAC-SHA256 taken over `v1.` and the body, so a future MAC can be added beside it without a flag day. Cookies issued before the change, `<body>.<signature>`, are still accepted until they expire.
- 6a3f583: A store that compares strings loosely (MySQL's default `utf8mb4_0900_ai_ci`) no longer leaks or aliases organization data. `OrganizationService` keeps only invitations addressed to exactly the address it looked up, so `GET /invitations` never lists `josé@…`'s invitation to the holder of `jose@…`, and only a custom role named exactly as asked, so `Owner` never stands in for `owner`. The drizzle MySQL tables declare those columns (invitation `email` and `role`, member `role` and `previous_role`, `default_role`, custom role `role`, domain `domain`) `utf8mb4_bin`; tables created earlier keep their collation until altered (the Drizzle guide has the statement). Drizzle's `IdentifierStore.replace` now releases the old identifier with a compare-and-swap and takes its claim back when it loses, so two concurrent email-change confirmations no longer leave the account holding both new addresses. `Testing.identifierStoreConformance` gains a concurrent-replace case.
- 28985ab: `Cipher.aes256GcmOpen`, `aes256GcmCipher` and `secretSealer` now open a sealed empty string, which they used to refuse as malformed.
- dc00769: `Http.make` builds `services` on Effect's own scheduler instead of a hand-built dispatcher. It still runs the build synchronously and throws at startup as before. The one difference: it now runs the build's queue until it is empty, so the first slice of a fiber the build forked last may run before `make` returns.
- 6ce55ed: The `KeyValueStore` stores now serialize their read-modify-writes within one process: `RateLimitStoreKV.increment`, `EmailOtpStoreKV.recordFailure`, the `IdentifierStoreKV` claim (`create`, `replace`) and the per-user indexes behind `deleteByUserId` / `deleteByEmail` each run under a lock shared by every store built over the same `KeyValueStore`. Concurrent requests in one process are all counted, only one of several concurrent claims of an identifier wins, and a token created alongside a revocation no longer survives it. Across processes these stores stay single-process only.
  
  `rateLimiterPersistenceLayer` now stores a key's window under `window:<key>` and its block under `blocked:<key>`, so no application key can name another key's block. Windows and blocks counted before the upgrade start afresh.
- 22b7743: `OrganizationService.setDefaultRole` (and `PATCH /organizations/:id` with `defaultRole`) now requires the actor to hold every permission of the role, as every other grant does: a `role:manage` holder could otherwise make `owner` the default and gain it through JIT or SCIM. `removeMember` ranks a deactivated member by the role they would return to, so an admin can no longer remove a deactivated owner. `OrganizationStore.createMember` must refuse a second membership for one `(organizationId, userId)`; `organizationStoreConformance` checks it.
- bb62c1d: `OutboundHttp.send` redacts every query value in the HTTP client's span (`url.full`, `url.query`) and errors, so an outbound lookup by email (such as a WorkOS `byEmail`) or a `login_hint` no longer reaches a trace.
- fdc7bb8: `Http.RemoteSession` no longer follows redirects. `relay` returns a `3xx` from the auth service untouched, with its `Location` and `Set-Cookie`, so the browser navigates and keeps its cookie; `read` and `readApiKey` fail with `RemoteSessionError` on one. Before, a real `fetch` followed the redirect server-side, sending the forwarded headers (an API key, `origin`) to the redirect target and serving its body from the app's origin. `relay(request)` without a `path` now forwards the query string too.
- 6fba4fa: The `SecondFactorGate` now counts however it is wired. Every sign-in service resolves the gate and `SecondFactorExemptMethods` where its layer is built, and reads them again on each call, so a gate given with `Layer.provide` is honoured as well as one merged beside the service. Before, the gate was read only from the request's context, so providing it with `Layer.provide` silently turned the second factor off. `Email.resolveSecondFactorCheck` (and its `SecondFactorCheck` type) is the same check for a host's own service.
- 05d155b: `makeSessionAtoms`'s `refresh.intervalMs` now polls on a fiber that lives in the session Atom's lifetime instead of a `setInterval`, so it ends with the Atom and leaves no timer to clear. The timing is unchanged: the first refetch comes one interval after the first subscriber, and polling stops with the last.
- 5111073: Session tokens are now 256 random bits, base64url-encoded (43 characters), instead of 160 bits in hex. Sessions issued before the change keep validating, since lookup is by the token's SHA-256 digest.
- 2965007: Cloudflare Access now caches its key set through the same `RemoteJwks` policy as the OAuth, SSO and One Tap verifiers (fresh for `keysTtl`, a forced refetch at most once per `minRefreshInterval`, the last keys kept when a refetch fails), and `JwtService` serialises creating its first key with a `Semaphore` instead of a hand-built `Deferred` hand-off. Behaviour is unchanged.
- 56391c4: SSO, SCIM and just-in-time membership now read an email address's domain through one parser, `Normalize.emailDomain`, and refuse an address that is not one plain addr-spec (`Normalize.isEmailAddress`). An IdP could assert `x@victim.test@own.test`, pass the managed-user check on its own domain and be given a just-in-time membership in the organization holding `victim.test`.

## 0.12.0

### Minor Changes

- 57fa0fd: A device session may now create an API key when its device grant carries the new `API_KEY_CREATE_SCOPE` (`"api-keys:create"`), so a CLI can sign in through the device grant and trade its session for a key. The client must be registered for the scope and the user sees it before approving. Updating a key still takes an interactive session, and every other machine session is still refused. `mayCreateApiKey(session)` reads the grant.
- 36735ea: Add a Drizzle `DeviceAuthorizationStore`, so the RFC 8628 device grant runs on PostgreSQL, SQLite or MySQL. Each dialect gains a `deviceAuthorizations` table (`effect_auth_device_authorizations`, in `migrationStatements` too), and `defineDeviceAuthorizationTable` maps the store onto an application's own table. `settle` and `claimApproval` stay atomic without `RETURNING`: a read, then one conditional write whose affected-row count decides.
  
  The core's `./testing` adds `deviceAuthorizationStoreConformance`, which checks that concurrent decisions land once, that a poll never undoes a decision, and that an approved request is claimed by exactly one caller.

## 0.11.0

### Minor Changes

- 28615db: Move to `@thomasfosterau/effect-connect` 0.6. `EmailSender.layerConnect` and `SmsSender.layerConnect` now require 0.6's `EmailService` and `SmsService`, so they compose with the 0.6 providers (`@thomasfosterau/effect-connect-resend` 0.6, …). An application on effect-connect 0.5 moves to 0.6 with this release.
- 76a2188: Raise the `@thomasfosterau/effect-jsonapi` peer, which only the `/http` and `/client` subpaths use, from `^0.22.2` to `^0.24.0`. An app on effect-jsonapi 0.22 must upgrade it before taking this release. The HTTP API and the client behave as before.

## 0.10.0

### Minor Changes

- 4ce6b39: `./sql` stores organizations. `OrganizationStoreLayer` (organizations, members, invitations, teams, team members and custom roles) joins `layer`, and `OrganizationDomainStoreLayer` (domain claims, with a partial unique index that allows one verified claim per domain) is exported beside it, outside `layer`. `schemaStatements` gains `auth_organizations`, `auth_organization_members`, `auth_organization_invitations`, `auth_teams`, `auth_team_members`, `auth_organization_roles` and `auth_organization_domains`, so `migrate` and the Alchemy `AuthSchema` resources create them on the next deploy. An app that provided its own `OrganizationStore` beside `layer` now has two in the merge; keep only one.
  
  `./testing` adds `organizationDomainStoreConformance`, and `organizationStoreConformance` now covers the whole contract: organizations by id and slug, membership and invitation lists, team lists, and `deleteOrganization`'s cascade.

## 0.9.0

### Minor Changes

- 6c618f1: Add `ApiKeyService.check`, a verify that spends nothing. It runs the same lookup and checks as `verify` (the owner exists and is neither banned nor SCIM-deactivated, the key is enabled, unexpired, has a use left and carries the required permissions) and answers the same result, but leaves `remaining`, `lastRefillAt` and `lastUsedAt` alone and takes no rate-limit token. Use it to re-validate a key on every request of a long-lived connection without using up its quota. **Breaking only for a hand-written `ApiKeyService` implementation**, which must now provide `check`.
- 511357b: Bound stored policy conditions and batch template loading. The `Condition` schema now rejects a condition more than `Condition.maxDepth` (64) levels deep or with more than `Condition.maxNodes` (4096) nodes before decoding it, so an over-deep stored document fails as a `SchemaError` instead of a stack-overflow defect; `Condition.isWithinBounds` checks the same limits, and `memoryPolicyStore` writes reject a condition beyond them. `effectivePolicies` loads templates with one `listTemplates` call instead of a `getTemplate` per link. The `PolicyStore` docs now say that one broken link fails every decision, and that tenant-written policies need validation on write and per-tenant scoping.
- 8c41d26: Bound every request: `Http.make` now counts body bytes as they stream in and answers `413` once they pass `maxBodySize`, even without a `Content-Length`. Identifier, name, token and URL fields take at most `MAX_IDENTIFIER_LENGTH` (320), `MAX_NAME_LENGTH` (256), `MAX_TOKEN_LENGTH` (4096) and `MAX_URL_LENGTH` (2048) characters, and attribute and metadata bags at most `MAX_ATTRIBUTES_BYTES` (8192) bytes as JSON (constants exported from `/http`); a larger write is refused with `400`, while stored values of any size are still answered. The multi-session device cookie is read as at most `maximumSessions` ids, and the base32 and WebAuthn base64url decoders run in linear time and memory.
- d3afdec: `CaptchaPlugin` checks what a token was minted for, not only `success: true`: new options `expectedHostname` (one or several), `expectedAction` (one, or one per endpoint) and `minScore` (0 to 1), and `recaptchaVersion: 2 | 3`. reCAPTCHA v3 answers `success: true` for every genuine token, bots included, so `recaptchaVersion: 3` without `minScore` makes the layer build die with the new `CaptchaConfigError`, and a token carrying a `score` that no `minScore` judges is refused. The siteverify answer is decoded with `Schema`, and the client address goes along as `remoteip` when the request has one.
  
  `PasswordResetService.requestPasswordReset(email, options?)` fires `beforeSendCode` (`method: "password-reset"`, the new `SendCodeMethod`) with `options.captchaToken`, before the address is looked up, so `CaptchaPlugin`'s `"sendCode"` endpoint now guards password-reset requests too. `POST /password-resets` takes an optional `captchaToken` attribute and answers `400` when the captcha refuses, and the client's `passwordResetRequest` takes `captchaToken`. With the default endpoints, a client that sends no token on a password-reset request is now refused: pass one, or leave `"sendCode"` out of `endpoints`.
  
  `PasswordResetRequestForm` takes the `captchaToken` getter `MagicLinkForm` and `EmailOtpForm` take, and sends its token with the request.
- aeaa5f0: Replace type assertions with checks:
  
  - The `KeyValueStore` stores decode every record they read with a schema, and `./sql` decodes the stored identifier type and email OTP purpose, so a value that is not the record its key or column names fails with `AuthError` instead of reaching a service.
  - `AuthorizationMiddlewareInstance` and `AuthorizationMiddlewareClass` now carry the guard's runtime key type, the new `AuthorizationMiddlewareKey<Id>` (`@effect-auth/AuthorizationMiddleware/<name>#<n>`), instead of the bare name. Each name is still its own type.
  - `RemoteJwks.KeySets.forUrl` shares a URL's keys between callers but refetches through each caller's own `fetch`, so a failure keeps that caller's error type; it no longer returns the same `KeySet` object for a URL.
  - The Twitter, Notion, TikTok and Kick providers fall back to the whole answer when the nested user is not an object, rather than reading it as one.
- 70c2c8e: The HTTP tier no longer hands a user's ban and SCIM attributes (`banned`, `banReason`, `banExpires`, `scimUserName`, `scimExternalId`, `scimDeactivated`) to the client. Every `users` resource and user view leaves out the keys of the new `Http.make` option `clientHiddenAttributes` (default `CLIENT_HIDDEN_ATTRIBUTES`; extend it with your own server-side keys, or pass `[]` for the old behaviour). The admin endpoints (`/admin/users`, `/user-bans`) still show the whole bag. `RemoteSession` reads the client view, so an app that authorizes on a hidden key over it needs that key left visible. The exported group layers read the `ClientHiddenAttributes` reference, which defaults to the same list.
- 4c8b37c: Add `ConfusablesPlugin`, an opt-in check that refuses a new email address which mixes scripts or passes for an ASCII address (UTS 39, Unicode 18.0 confusables).
  
  - New hook point `beforeClaimEmail` (`ClaimEmailArgs`: `{ email, flow, userId? }`), fired with the normalized address by `EmailPasswordService.signUp`, by the magic-link and email OTP sign-ins that create a user, and by `AccountManagementService.requestEmailChange` after the current address is told. `requestEmailChange` resolves `Hooks` optionally.
  - `ConfusablesPlugin({ restriction?, asciiLookalikes?, flows? })` guards it and fails with the new `ConfusableEmailError` (code `CONFUSABLE_EMAIL`), which joins `HookError`; the HTTP tier answers it `400`, including on `POST /email-changes`, which now also answers the other hook refusals as the other hook-guarded flows do.
  - `skeleton`, `restrictionLevel` and `confusableEmailReason` are exported from `./plugins`.
- 9a79494: Record the credential class on the session at issuance. **Breaking:** the class a request is judged by now comes from the session, never from the carrier of its token.
  
  - A session issued by the device grant carries `attributes.credentialClass: "machine"`; every other session reads as `"interactive"`. `sessionCredentialClass(session)` reads it, and `SessionService.setSessionAttributes` never changes it (nor `attributes.deviceGrant`), so a machine-issued session can never become interactive.
  - `AuthMiddleware` (both schemes) and `OptionalAuthMiddleware` provide `CurrentCredential` from the session: a browser session's token sent as `Authorization: Bearer` stays interactive. `Http.credentialClassFromRequest` is removed. `SessionResolution.credentialClassOf(presence, session?)` takes the resolved session (an API key is still `"machine"`), `RemoteSession`'s `EdgeSession.credentialClass` follows it, and `SessionContext.authenticatedLayer` defaults to the session's class.
  - `PATCH /api-keys/:id` requires an interactive session, as `POST /api-keys` does, so a machine session cannot widen a key's permissions, expiry or uses (`403`).
  - `Authorizer` and `Protected`'s `protectedField` build their policy request with one helper, so a protected field's decision sees `CurrentCredential` as `context.credentialClass`, as `Authorizer.check` does.
- 03f4aff: Bind the device authorization grant to registered clients and the scopes they ask for. **Breaking:**
  
  - `DeviceAuthorizationConfig` takes a required `clients` list (`DeviceClient`: `id`, `name`, `scopes`). `begin` takes a required `clientId`, and `POST /device/code` refuses an unknown client with `invalid_client` and a scope the client is not registered for with `invalid_scope` (each the `message` of a `400`). A request whose client is removed later can no longer be looked up, approved or redeemed.
  - The verification page looks a code up before the user decides: `DeviceAuthorizationService.lookup` and `POST /device-authorizations/lookups` answer the client's id and name, the requested scopes and the status, as a `device-authorizations` resource named by the device code's digest. `POST /device-authorizations/decisions` now answers `200` with that resource instead of `204`, and `approve` / `deny` return it.
  - Denying needs a session, as approving does; `deny(userCode, userId)` records who denied. Lookups and decisions are limited to 10 per signed-in caller per 15 minutes, one bucket per caller instead of one per guessed code, beside a per-address rule for `/device-authorizations/lookups`.
  - The session a device receives records the grant under `attributes.deviceGrant` (`{ clientId, scopes }`), which `deviceGrantOf(session)` reads, so an app can restrict what a device session may do. `DevicePollResult` carries it as `grant`.
  - `DeviceAuthorizationStore` replaces `update` with two conditional writes: `settle(userCode, decision, now)` records a decision only on a pending, unexpired request, and `touch(deviceCode, { lastPolledAt } | { interval })` writes only that field and returns the current record. A poll racing a decision can no longer write a stale status back, and a denial can no longer become an approval. `memoryDeviceAuthorizationStore` in `/testing` is the reference implementation.
  - The browser client gains `device.lookup`; `device.code` requires its payload, and `device.approve` / `device.deny` resolve to the `DeviceAuthorizationView`. `./client/testing` registers `FIXTURE_DEVICE_CLIENT`.
- b5c935d: The device authorization grant's device endpoints speak RFC 8628 on the wire. **Breaking** for every device client:
  
  - `POST /device/code` takes `client_id` and a space-delimited `scope` (form-encoded, as RFC 8628 §3.1 specifies, or JSON) and answers `device_code`, `user_code`, `verification_uri`, `verification_uri_complete`, `expires_in` and `interval`. `DeviceBeginResult` gains `verificationUriComplete` (`verificationUri` with `?user_code=`).
  - `POST /device/token` takes `grant_type=urn:ietf:params:oauth:grant-type:device_code`, `device_code` and `client_id`. An approved poll answers an RFC 6749 token response, `{ access_token, token_type: "Bearer", expires_in, scope }`, whose `access_token` is the device's session token, sent as `Authorization: Bearer`; it no longer sets a session cookie or answers the user.
  - Every refusal from either endpoint is a `400` RFC 6749 error object, `{ error, error_description }`, instead of `{ message }`: `invalid_request`, `invalid_client`, `invalid_scope`, `unsupported_grant_type`, `invalid_grant`, `authorization_pending`, `slow_down`, `access_denied` and `expired_token`. A session hook refusing the grant (a ban or lockout) is `access_denied`, and a hook's rate limit `slow_down`.
  - `DeviceAuthorizationService.poll(deviceCode, clientId?)` refuses a device code issued to another client with `invalid_grant`, before it writes anything.
  - The browser client's `device.code` and `device.token` take and answer the RFC shapes (`DeviceTokenView`), and an `AuthClientError` from an RFC-tier error object carries its `error` as the message.
- c9e519b: Move the core's hashing, HMAC, AES-GCM, PBKDF2 and WebAuthn signature checks onto `effect/crypto`, so the root no longer reaches `node:crypto` for them. **Breaking.**
  
  - `hashToken`, `sha256`, `hmac`, `aes256GcmSeal`, `aes256GcmOpen` and `aes256GcmCipher` now return Effects that require the `effect/crypto` services (`Digest`, `Mac`, `Aead`, `SecureRandom`). The `TokenCipher` that `aes256GcmCipher` yields keeps its Effect `encrypt` / `decrypt`. Provide `Auth.PlatformCrypto.layer` (Web Crypto, now exported from the root), or wrap a call in `Auth.PlatformCrypto.provide`:
  
    ```ts
    // before: const digest = Auth.hashToken(token)
    const program = Effect.gen(function* () {
      const digest = yield* Auth.hashToken(token);
      const cipher = yield* Auth.aes256GcmCipher(secret);
      return { digest, sealed: yield* cipher.encrypt(digest) };
    }).pipe(Effect.provide(Auth.PlatformCrypto.layer));
    // outside a layer
    const digest = await Effect.runPromise(Auth.PlatformCrypto.provide(Auth.hashToken(token)));
    ```
  
    The stored formats do not change: digests are the same hex SHA-256, and sealed values keep `base64url(iv ‖ tag ‖ ciphertext)`, so existing rows and cookies still read.
  
  - Services that took these helpers through their layers now list the services in their requirements (`Digest`, and for the encrypting ones `Aead`, `Mac` or `Signature`). `PlatformCrypto.layer` provides all of them.
  - `pbkdf2Hasher` derives through `Kdf` (PBKDF2-SHA256 over Web Crypto) and stays the default `PasswordHasher`; its hash format is unchanged. It takes optional `kdf` and `random` overrides.
  - scrypt moved to the Node-only subpath `@thomasfosterau/effect-auth/scrypt`, as an opt-in verifier for older hashes. `PasswordHasher.layerScrypt` is removed; use the subpath's `layer(options)` or put `scryptHasher` beside the default in a `multiAlgorithmVerifier`, which rehashes to PBKDF2 on sign-in:
  
    ```ts
    import { scryptHasher } from "@thomasfosterau/effect-auth/scrypt";
    const verifier = Auth.Password.multiAlgorithmVerifier([
      Auth.Password.pbkdf2Hasher(),
      scryptHasher(),
    ]);
    ```
  
  - WebAuthn signature checks run through `Signature`. `verifyDerSignature` is replaced by `verifySpkiSignature(algorithm, spki, message, signature)` (ES256 takes the authenticator's DER signature, a malformed one verifies `false`), and `jwkToSpkiDer` now takes the algorithm first and returns an Effect. `WebAuthnService` requires `Signature`.
  - `hashBackupCode` returns an Effect. The session cache cookie's encode and decode return Effects, and `ResolvedSessionCache.encryptionKey` is replaced by `encrypt: boolean`.
- 9b2c5ce: Effect idioms audit.
  
  **Breaking:**
  
  - `Authorizer.layer` and `Rbac.layer` fail with the new `Authorizer.PolicyValidationError` (a `Schema.TaggedError`) when a policy does not validate, instead of an `AuthError` subclass. Match on `_tag === "PolicyValidationError"` rather than `instanceof AuthError`, and widen a layer's annotated error type to include it.
  - The SQL RBAC reads (`readRbacPolicies` and `makeRbacEntityResolver`'s `resolve`) fail with `AuthError` on a database failure instead of dying, so `readRbacPolicies` now has an `AuthError` error channel. Handle it where you build the `Authorizer` from it.
  - The Argon2 hashers (`Password.argon2Hasher` and the argon2 package's `argon2Hasher`) throw `Password.Argon2ConfigError` instead of a `RangeError` for a configuration whose hashes would not verify. Catch it by class or by `_tag`.
  
  **Other changes:**
  
  - The argon2 hasher draws salts from a `SecureRandom` service. Its new `random` option takes one, and it defaults to core's Web Crypto `PlatformCrypto.instance`.
  - Generated user, identifier and policy-link ids are UUIDv4s from `SecureRandom` rather than `crypto.randomUUID`. They have the same format as before.
- 65bc383: Make email and password changes safe by default. **Breaking:** `AccountManagementService.requestEmailChange(userId, newEmail, reauthentication)` takes a third argument, and `AccountManagementConfig` requires `sendEmailChangeNotice` (`emailCallbacks` derives it, purpose `"email-change-requested"`).
  
  - Starting an email change re-authenticates: an account with a password gives `currentPassword` (`InvalidCredentialsError` when wrong); an account without one gives the session it is on, which must be its own, not an impersonation, and created within `reauthenticationMaxAge` (default 5 minutes). Otherwise it fails with the new `ReauthenticationRequiredError` (`REAUTHENTICATION_REQUIRED`). `POST /email-changes` takes `currentPassword`, answers `403` without re-authentication and `400` for a wrong password, and has a default IP rate limit (10 per 15 minutes).
  - The current address is told at request time, naming the new address, before the new address is checked, whether or not it is free.
  - `changePassword` (and `PATCH /users/me/password`) now revokes the user's other sessions and every trusted device by default; pass `revokeOtherSessions: false` to keep them.
  - A password reset and disabling multi-factor revoke the user's trusted devices, when a `TrustedDeviceStore` is present.
- 4189a4f: Bans and SCIM deactivation are enforced in the core, with no plugin to wire. `SessionService.createSession` and `validateSession` fail with `UserBannedError` for a banned (unlapsed) or SCIM-deactivated user, whatever `Hooks` the service was built with, so every sign-in method and every presented session is refused. `AdminService.banUser` and SCIM deactivation (`PATCH active:false`, `DELETE /Users/:id`) now also revoke the user's API keys and the OIDC provider's access and refresh tokens and consents. The session cookie cache always gates `banned`, `banExpires` and `scimDeactivated`, whatever `serverOnlyAttributes` says. `BannedUserPlugin` and `ScimDeactivatedPlugin` are deprecated no-ops; drop them from your hook stack. JWTs already issued still run to their expiry.
- 7dd6f0d: Every sign-in method now consults the `SecondFactorGate`, not only the password methods: the magic link, the email and phone one-time codes, `redeemOneTimeTokenForSession`, the sign-in after an email verification, OAuth `signInWithCallback`, SSO (OIDC and SAML) and Google One Tap return the gate's challenge as `secondFactor`, and no session, for a user it requires a second factor of. Possession of a mailbox, phone or IdP account no longer skips an enrolled second factor.
  
  `Email.exemptFromSecondFactor(...methods)` (the `SecondFactorExemptMethods` reference) lists the methods sufficient alone, for instance `"sso"` for an IdP that enforces its own multi-factor policy; it is empty by default. `Email.secondFactorChallenge(user, method)` is the check itself, for a host that issues a session on its own (after a passkey assertion, say).
  
  Breaking: `MagicLinkResult`, `EmailOtpAuthResult`, `PhoneOtpAuthResult`, `OAuthSignInResult`, `SsoSignInResult`, `GoogleOneTapSignInResult` and `redeemOneTimeTokenForSession`'s result are now `SessionOrChallenge` unions: `session` and `token` are absent when `secondFactor` is present. Over HTTP, `POST /sessions` answers these methods' challenge with `202` as it does for passwords, `POST /email-verifications/redemptions` can answer `202` with the challenge, and the SSO callbacks answer `secondFactor` in the body without a session cookie.
- 390d0eb: `Guard.ViewerShape` is renamed `Guard.Viewer`: what the guards need of a viewer, an id and one rung.
- 5158442: Check every new password against Have I Been Pwned, and verify the current password through `MultiAlgorithmVerifier`.
  
  - `HaveIBeenPwnedPlugin` reads a non-2xx answer (a `429`, a `503`, a challenge page) as the API being unavailable, so `failClosed: true` now refuses on it instead of allowing the password. It gives up after `timeout` (new option, default 5 seconds) and sends `Add-Padding: true`.
  - New hook points `beforeChangePassword` and `beforeSetPassword` (`ChangePasswordArgs` / `SetPasswordArgs`: `{ userId, newPassword }`). `EmailPasswordService.changePassword` fires the first after the current password verifies, `setPassword` the second, and `HaveIBeenPwnedPlugin` guards both. `PATCH /users/me/password` answers a hook refusal as the other hook-guarded flows do (`400` for a breached password, `429` for a rate limit).
  - `changePassword` and `MultiFactorService.enable`, `disable` and `regenerateBackupCodes` check the current password through `MultiAlgorithmVerifier` when it is present, as sign-in does, so after a hasher switch a user with a legacy hash no longer gets a `500`.
- bc22d09: Impersonation has guard rails. `AdminService.impersonateUser` takes the actor's session as a third argument and refuses an administrator target unless `AdminConfig.allowImpersonatingAdmins` is set, and refuses to start from a session that is itself an impersonation. `impersonationSessionDuration` is now enforced: `SessionService` caps the session's `expiresAt` at `attributes.impersonationExpiresAt` and refuses it past that deadline, and the layer fails at build when the duration is not finite and positive.
  
  While impersonating, credential and identity changes are refused with the new `ImpersonationForbiddenError` (`IMPERSONATION_FORBIDDEN`; `403` over HTTP): password, email, multi-factor, passkeys, API keys, linked accounts, usernames, identifiers and account deletion. The new `Impersonation` namespace exports `assertNotImpersonating` and `guardCurrentSession` for an application's own operations.
  
  `AdminService.stopImpersonating` ends an impersonation (`DELETE /impersonations/current` goes through it), and the new `afterImpersonationStart` / `afterImpersonationStop` hooks fire when one starts and stops; `AuditPlugin` logs both. `AdminService` now requires `Hooks`.
- c9e09af: Key IPv6 clients on their /64 in every address-keyed rate limit: `Http.make`'s `ipRateLimit`, `IPRateLimitPlugin` and the dynamic client registration limit. Every address of one /64 now draws on one budget, so rotating through a customer's block no longer earns a fresh one per address; IPv4 keying is unchanged. `ipRateLimit.ipv6PrefixLength` and `IPRateLimitPlugin({ ipv6PrefixLength })` change the length (an integer from 1 to 128, `128` restoring per-address keys); any other value fails at startup with `RateLimiterConfigError`. New exports: `rateLimitAddressKey`, `isIpv6RateLimitPrefix` and `DEFAULT_IPV6_RATE_LIMIT_PREFIX`. Existing IPv6 rate-limit rows are keyed per address and expire with their windows.
- 934eebe: Move JWT, JWKS and every JWS onto `effect/jose`, and store JWT private keys as JWE. **Breaking.**
  
  - `JwtKeyPair` holds `effect/jose` shapes: `publicKeyJwk` is now `publicKey` (a `Jwk.PublicJwk`) and `privateKeyPem` is now `privateKey`, the stored private key. `generateKeyPair(algorithm)` takes no crypto argument, requires `SecureRandom` and `Signature`, and returns a `GeneratedJwtKeyPair` whose `privateKey` is a `Redacted<Jwk.PrivateJwk>`, not yet encrypted.
  - `JwtService` writes new private keys as a compact JWE (`dir` + `A256GCM`, under the root secret's `jwt-private-key` key or the `{ secret }` override's), with the key id in the authenticated protected header; a JWE moved to another key id does not open. A custom `{ cipher }` encrypts the private JWK's JSON. Keys stored before (`v2.` sealed, the earlier override ciphertext, or plaintext PEM) still sign.
  - `getJwks()` returns `{ keys }` of `Jwk.PublicJwk`, each with `kid`, `alg` and `use: "sig"`.
  - `RemoteJwksVerifier` verifies RS256 as well as ES256 and EdDSA (`algorithms` narrows the list), requires `exp`, and fetches the JWKS through `effect/jose`'s remote key set: HTTPS only, cached for `cacheTtlMs`, refetched once per cooldown for an unknown `kid`. `RemoteJwksVerifier.layer(config)` uses the platform `fetch`; `RemoteJwksVerifier.layerHttpClient(config)` takes the `HttpClient` from context. `remoteJwksVerifier(config)` now requires `HttpClient`, `Scope` and `Signature`.
  - OIDC `id_token` verification, Cloudflare Access and `appleClientSecret` sign and verify through `effect/jose`.
  - Removed from `Cipher`: `JwsAlgorithm`, `exportedPublicJwk`, `generateJwsKeyPair`, `signJws` and `verifyJws`. Use `effect/jose`'s `Jwk` and `Jws`.
  
  Migration: a custom `JwtKeyStore` renames its two fields (`publicKeyJwk` to `publicKey`, `privateKeyPem` to `privateKey`); the stored values need no rewrite. No first-party adapter implements `JwtKeyStore` (`Testing.memoryJwtKeyStore` is updated), so the Drizzle and Alchemy packages are unchanged. A `RemoteJwksVerifier` pointed at an `http://` JWKS must move to HTTPS.
- 666cb31: Add `KeyValueStoreTake`, an optional atomic get-and-delete beside the `KeyValueStore` (Redis `GETDEL`, a Durable Object). When it is provided where the `*StoreKV` layers are built, every single-use `consume` (`OAuthStateStoreKV`, `EmailVerificationStoreKV`, `PasswordResetStoreKV`, `MagicLinkStoreKV`, `PendingMultiFactorStoreKV`) takes its record with one `take` call, so two instances sharing one backend can no longer both spend one OAuth state or token. Without it, `consume` keeps its per-process semaphore, and the docs now say those stores are single-instance only. `layerMemoryKeyValueStore`, and so `Testing.memoryStores`, provides one.
- 342aa55: Split the `KeyValueStore` stores by what a `KeyValueStore` can support. `layerKV` now holds only the token and state stores (`OAuthStateStoreKV`, `ChallengeStoreKV`, `EmailVerificationStoreKV`, `PasswordResetStoreKV`, `MagicLinkStoreKV`). The counter stores (`RateLimitStoreKV`, `EmailOtpStoreKV`, `PendingMultiFactorStoreKV`) and `IdentifierStoreKV` are documented as development and single-process only, since their read-modify-write counts and read-then-write uniqueness checks don't hold across processes. The new `layerKVSingleProcess` is `layerKV` plus the three counter stores, and `Testing.memoryStores` uses it.
  
  **Breaking:** a composition that took `RateLimitStore`, `EmailOtpStore` or `PendingMultiFactorStore` from `layerKV` must now provide them: from `effect-auth/sql` in production, or with `layerKVSingleProcess` in development.
  
  The module docs no longer suggest an eventually consistent backend such as Cloudflare KV for any of these stores. `ChallengeStoreKV.get` and `RateLimitStoreKV.get` now fail with `AuthError` when the backend fails, instead of dying. Every KV store's `AuthError` keeps the backend error as its `cause`. `MagicLinkStoreKV.getByEmail` returns the newest token for an address, not the oldest.
- e0c9f41: **Breaking:** zero-argument members and exports that only returned an Effect or a Layer are now that Effect or Layer. Drop the call:
  
  - Store members: `AnonymousUserStore.createAnonymousUser`, `JwtKeyStore.getActive` and `list`, `OidcClientStore.list`, `PolicyStore.listPolicies` and `listTemplates`, `SsoProviderStore.list`. A custom store implements them as Effects, for example `list: Effect.sync(() => [...rows])`.
  - Service members: `GoogleOneTapService.createNonce`, `JwtService.getJwks`, `OidcProviderService.listClients`.
  - Exports: `RateLimit.make`, `OAuth.generateState`, `generatePKCE` and `generateNonce`, `Observability.recordSessionCreated`, `recordSessionInvalidated` and `recordMultiFactorChallenge`, and, from `./http`, `otpChallengesGroupLayer`, `passwordResetsGroupLayer`, `googleOneTapNoncesGroupLayer` and `scimGroupLayer`.
- c7998b9: List operations no longer load the whole directory. SCIM `GET /Users` with `userName eq "…"` (the filter IdPs send on every sync) resolves the user through the email identifier and a membership check instead of reading every member, and the unfiltered list reads one page of memberships through the new optional `OrganizationStore.listMembersByOrganizationPage` (oldest first; without it, the service slices the full list as before), with `totalResults` from `countMembersByOrganization`. `Testing.organizationStoreConformance` checks the new method when a store implements it.
  
  `./sql`'s `AdminUserStore.listUsers` searches, orders and pages in SQL (`LIKE … ESCAPE`, `ORDER BY` the earliest email then id, `LIMIT` / `OFFSET`), counts matches with `COUNT(*)`, and selects explicit columns, so `password_hash` is never read. Its order is now the database's binary order of the addresses instead of `localeCompare`. `AdminService.listUsers` caps `limit` at the new `AdminConfig.maxListLimit` (default 100) and applies it when no limit is given.
- 8feb236: `MultiFactorService.enable` now fails with the new `MultiFactorAlreadyEnabledError` when the user already has a confirmed enrolment, instead of overwriting it unverified and leaving the account without a second factor until the new one was confirmed; `POST /multi-factor-enrollments` answers it `400`. Remove the enrolment with `disable` first. An enrolment that was never confirmed is still replaced.
  
  The `docs: true` reference page loads Scalar at a pinned version with a Subresource Integrity hash, and the `./sql` WebAuthn challenge store reports an undecodable row as `AuthError` rather than a defect.
- aa4e451: **Breaking:** every package follows Effect's export layout. The root barrel re-exports each public module as a PascalCase namespace and nothing flat, and each module is also its own PascalCase subpath.
  
  - `@thomasfosterau/effect-auth`: `Auth.SessionService` becomes `Auth.SessionService.SessionService`, `Auth.User` (the record) becomes `Auth.Types.User`, and `Auth.AuthError` becomes `Auth.Errors.AuthError`. A named import moves to its module's subpath: `import { SessionService } from "@thomasfosterau/effect-auth/SessionService"`.
  - The cluster subpaths are PascalCase: `./Email`, `./OAuth`, `./Password`, `./Plugins`, `./MultiFactor` and `./Ladder` replace `./email`, `./oauth`, `./password`, `./plugins`, `./multifactor` and `./ladder`. The subpaths that gate an optional peer or a runtime stay as they are: `./http`, `./client`, `./client/atoms`, `./client/testing`, `./sql`, `./saml`, `./scrypt` and `./testing`.
  - `utils` is now the `Normalize` module (`Auth.Normalize.normalizeEmail`).
  - Each adapter's root exports one namespace per module, for example `Drizzle.Layers.layer`, `Drizzle.Database.databaseLayer`, `SvelteKit.Handle.handle`, `Argon2.Argon2.argon2Hasher`, `AuthD1.Storage.layer` and `Postgres.Postgres.layer`. Each module is also a subpath (`@thomasfosterau/effect-auth-drizzle/Layers`).
- 605f0fa: Email addresses are now normalised under IDNA before they are stored or compared. `normalizeEmail` still trims the address and lower-cases the local part, and now also NFC-normalises the local part and converts the domain to punycode (UTS 46 / IDNA 2008, through the WHATWG URL host parser every runtime ships). So `bob@exämple.com`, the same address with a decomposed `ä`, `bob@EXÄMPLE.com` and `bob@xn--exmple-cua.com` are one identifier, full-width domain letters map to ASCII, and an internationalised domain stays distinct from its ASCII look-alike. A domain the parser refuses is lower-cased and NFC-normalised instead, so it still compares exactly. The new `normalizeDomain` export does the domain half. Every flow that stores or looks up an email goes through it, including SSO and Google One Tap sign-in, Cloudflare Access, SCIM, `POST /email-verifications`, and the SSO and organization domains, which now match an email's punycoded domain.
  
  **Migrating stored identifiers.** A printable-ASCII address normalises exactly as before, so only stored values with a non-ASCII character can change, and until they are rewritten their owners cannot sign in with them. Before deploying:
  
  1. Find the email identifiers with a non-ASCII character. On `./sql`, PostgreSQL: `SELECT id, user_id, value FROM auth_identifiers WHERE type = 'email' AND value ~ '[^ -~]'`; SQLite and D1: `... AND value GLOB '*[^ -~]*'`. Other stores: scan `type = 'email'` values the same way.
  2. For each, compute `normalizeEmail(value)` in application code. When no other identifier holds the result, `UPDATE auth_identifiers SET value = <result> WHERE id = <id>`.
  3. When another identifier already holds the result, two accounts were registered under spellings of one address, which this change exists to stop. Don't rewrite either automatically: keep the verified (or older) one, and settle the other with its owner.
  4. Do the same for other stored addresses and domains you keep beyond `auth_identifiers`: pending organization invitations (`Invitation.email`), SSO provider `domain`s and organization domain claims. Magic links, email OTPs and email verifications expire on their own; for a rewritten address, the email-OTP failure budget (`auth_email_otp_failures`) and the per-recipient send cap start again.
- 2d7dc18: `OAuthAccountStore.create` is a plain insert: a provider account already linked is refused, and `OAuthService` re-reads it and fails with `OAuthAccountConflictError` (now also in `handleCallback`'s and `signInWithCallback`'s error channels), so two concurrent first sign-ins with one provider account no longer both win and a link no longer moves silently to another user. `update` is keyed on `id`, refreshes only the tokens and profile fields, never changes `userId` and never creates a link; it returns the stored link, or `null` when none has that id. `linkToUser` updates an existing link only, and only one that is unlinked or already that user's: a link another user holds is refused with `AuthError`. The `./sql` store and `Testing.memoryOAuthAccountStore` follow, `Testing.oauthAccountStoreConformance` gains a duplicate-link case, an update case and a `linkToUser` case, and `docs/guides/byo-stores.md` no longer recommends an upsert. A custom store that upserts in `create` or `update`, or whose `linkToUser` reassigns a held link, must change.
  
  `SessionStore.update` must never create a session: a session signed out or revoked between a read and its write stays gone. `Testing.memorySessionStore`, the README's map store and the JSDoc examples now update only a stored session, and `Testing.sessionStoreConformance` gains a case for it.
- 692c5b6: Harden the OAuth client and fix the presets that read an email address.
  
  - A provider profile with no account id now fails with `OAuthProviderError` instead of becoming the account `(provider, "")`.
  - `verifyIdToken` requires a numeric `exp` and a JWKS key of the header's algorithm (`RSA` for RS256, `EC` P-256 for ES256, `OKP` Ed25519 for EdDSA, and a matching `alg` when the key declares one). New `Cipher.jwkSuitsAlgorithm` is the check.
  - A provider with `getUserInfoFromIdToken` must set `issuer`; without it, every sign-in fails.
  - `GoogleProvider` reads Google's `verified_email`, so a Google-verified address auto-links. `MicrosoftProvider` maps Graph's `mail` (else an address-shaped `userPrincipalName`) and `displayName`, unverified. `GitHubProvider` takes the primary address and its verification from `/user/emails`, so a private address works. A string `email_verified` (Apple's `"true"`) reads as a boolean.
  - `TwitterProvider`, `RedditProvider`, `TikTokProvider` and `RobloxProvider` are documented as link-only: they return no email, so they link to a signed-in account and then sign it in, but never create one.
- 4da18de: Breaking: an OIDC `id_token` is no longer accepted as a first-party bearer JWT. `JwtService.sign` now issues access JWTs with the header `typ: "at+jwt"` (RFC 9068, exported as `ACCESS_TOKEN_TYPE`), and `JwtService.verify` and `RemoteJwksVerifier` refuse any token without that type (`application/at+jwt` is accepted too); `RemoteJwksConfig.tokenType` sets another type for a third-party issuer. The OIDC provider signs `id_token`s through the new `JwtService.signIdToken(claims)`, which keeps `typ: "JWT"` and writes only the OIDC claims plus `iat` and `exp`: `definePayload` claims and the configured `audience` no longer reach an `id_token`. Keys and the JWKS endpoint are unchanged. A JWT issued before the upgrade carries `typ: "JWT"` and is refused, so its holder mints a new one (`POST /tokens`); by default it would have expired within 15 minutes anyway. A custom `JwtService` implementation needs a `signIdToken`.
- c7f3e0b: The OIDC provider's `refresh_token` grant now treats concurrent presentations of one refresh token as reuse: every one is refused with `invalid_grant` and the token family is revoked, including the tokens the first request was issued, as a later replay already was. A client that double-submits a refresh is signed out. The rotation record is now written before the token is spent, so a presentation that finds the token gone always finds it.
- 9213fe2: Breaking: `POST /oauth2/token` refusals are RFC 6749 §5.2 error responses. The body is `{ error, error_description? }` instead of `{ message }`, so generic OAuth clients can read them. `invalid_client` answers `401` with `WWW-Authenticate: Basic realm="oauth"`, every other refusal `400`, and every answer stays `Cache-Control: no-store`. A request the endpoint cannot decode (a missing `grant_type`, a non-string member) answers `400` `invalid_request` in the same shape. A consumer that read `message` reads `error`.
- 8b47bd6: Breaking for bring-your-own `OidcTokenStore`s: refresh-token reuse detection now lives in the store, and grants are revoked when their user or client goes.
  
  - A rotated refresh token leaves a `kind: "rotated"` record in the `OidcTokenStore` (under a key derived from its digest, expiring with the family), replacing the per-process map. Presenting it again revokes the whole family on any instance and after a restart.
  - `OidcTokenStore` drops the optional `listByFamily` and gains two required methods: `deleteByFamily(familyId)` and `deleteByClientId(clientId)`. `Testing.oidcTokenStoreConformance` checks both.
  - Every access token carries its grant's `familyId`, so a detected replay revokes the family's access tokens too.
  - Every code and refresh grant loads the user, including a refresh down-scoped to drop `openid`. A user who is gone, banned or SCIM-deactivated gets `invalid_grant`, and `/oauth2/userinfo` refuses their access tokens. A refused banned or deactivated user's OIDC tokens are deleted, so a lapsed ban restores none.
  - `/oauth2/userinfo` refuses an access token whose client is disabled or deleted, and `deleteClient` deletes the client's tokens.
  - Discovery no longer advertises `end_session_endpoint`, which no route served.
  - `/oauth2/token` answers Basic credentials with a malformed percent-escape as `invalid_client` (401) instead of a 500.
- 6fbfa58: Add the operator's domain lookup, and show who attested a domain claim only to platform admins.
  
  - `GET /admin/organization-domains?filter[domain]=` (admin-gated, as the attestation and release are) answers every organization's claim on a domain, in any state, oldest first, so a dispute can find the claim id to release. It is `OrganizationService.listDomainClaims(domain)` on the server and `client.admin.lookupDomain(domain)` in the browser client. A missing or invalid domain answers `400`.
  - **Breaking:** `OrganizationDomainStore` gains a required `listByDomain(domain)` (every claim on a normalized domain, oldest first). `memoryOrganizationDomainStore` implements it; a custom store must add it.
  - **Breaking:** tenant reads of `organization-domains` (`GET /organizations/:id/domains`, `POST /organizations/:id/domains`, `POST /organization-domains/:id/verifications`) no longer carry the `attester` relationship, and the client's `organization.listDomains`, `addDomain` and `verifyDomain` no longer answer `attestedBy`. Only the platform-admin endpoints answer it, as the new `Http.Resources.OperatorOrganizationDomain` view; `Http.Resources.OrganizationDomain` is now the tenant's view, without `attester`.
- 67435fc: **Breaking:** the browser client, the session Atoms, the ladder and the Svelte binding answer "nothing" with `Option`.
  
  - `./client`: `getSession()` resolves `Option<SessionWithUserView>` (`None` on a `401`). `AuthClientOptions` and the send payloads spell their optional members `readonly x?: T`. The client now imports `effect/Option` at runtime, its only Effect module.
  - `./client/atoms`: `SessionResult` is an `AsyncResult<Option<SessionWithUserView>, AuthClientError>`; `data` and `error` (on the Atoms and on `SessionState` / `SessionListState`) are `Option`s. The cross-tab message carries no `data` key when signed out.
  - `./ladder`: `hasAtLeast` takes the holder as `Option<RungHolder>` (`Option.none()` is anonymous). The module imports `effect/Option`, and nothing else.
  - `effect-auth-svelte`: `$session.data` and `$sessions.data` are `Option`s, so templates unwrap them (`Option.isSome($session.data)`). `effect` is now a runtime peer (`effect/Option`). A form's `captchaToken` prop returns `Option<string>`, and its optional props are `readonly x?: T`.
- 93a21c7: **Breaking:** options objects spell an optional member `readonly x?: T`, without `| undefined`. Under `exactOptionalPropertyTypes`, a caller that holds a value that may be `undefined` leaves the key out, for example with `...(x !== undefined && { x })`, instead of passing `x: undefined`. This covers every service `layer(...)` config, the sign-in and send inputs, the hook attempts and the HTTP handler options.
  
  Also breaking:
  
  - `ProfileMap.str` returns `Option<string>`, and `ProfileMap.profile` takes `email`, `name` and `picture` as `Option<string>`, so a custom `mapProfile` passes `str(...)` results straight through.
  - `RootSecret.Encryption` no longer includes `undefined`; `sealerFor` takes it as an optional parameter.
- 3aaae40: **Breaking:** the public results and fields that answered `null` for "nothing" now answer an `Option`:
  
  - `primaryEmail`, `primaryEmailValue`, `anyEmail` and `anyEmailValue` return `Option<Identifier>` / `Option<string>`, and `getPhoneNumber` resolves to `Option<string>`.
  - `MultiFactor.verifyTotp` resolves to `Option<number>`, the matched time step, `None` for a wrong code.
  - `TrustedDeviceService.verify` resolves to `Option<string>`, the device's user id.
  - `OrganizationService.provisionJitMembership` resolves to `Option<Member>`.
  - `ManagedUser.provisionedBy` returns `Option<ProvisionedBy>`.
  - `Entity.getEntity` and `Entity.getAttribute` return an `Option`.
  - `decodeSessionCacheCookie` and `aes256GcmOpen` resolve to an `Option`.
  - `AccountManagementConfig.sendDeleteAccountVerification` receives `email: Option<string>`, and `notifyEmailChanged` receives `oldEmail: Option<string>`.
- 4db7b04: **Breaking:** store contracts answer a miss with `Option` instead of `null`. Every store lookup that can legitimately find nothing (`SessionStore.get` and `touch`, `UserStore.get`, `IdentifierStore.getByValue`, the token stores' `get`, `consume` and `getLatestByUserId`, `ApiKeyStore.recordUse`, the organization, SSO, SCIM, OAuth, WebAuthn, OIDC-provider and device-authorization lookups, and the rest) now returns `Effect<Option<X>>`, `Option.none()` on a miss. A hand-written store wraps its driver's answer with `Option.fromNullishOr` (or `Option.fromUndefinedOr`, `Arr.head`), and `succeed(null)` becomes `Effect.succeedNone`. The built-in in-memory, `KeyValueStore` and `/sql` stores and `Testing`'s store conformance suites follow the new contract; service results are unchanged in this release.
- acf056e: Organization membership and invitations can no longer be used against other users.
  
  - `addMember` (and `POST /organizations/:id/members`) adds only a user the organization manages, as `Auth.ManagedUser.isManagedUser` decides; an unknown user id is refused alike, and anyone else joins by invitation. `OrganizationService.layer` now requires `UserStore`.
  - `leaveOrganization(userId, organizationId)` lets a member leave without `member:delete`; over HTTP, `DELETE /organization-members/:id` of your own membership leaves. The last active owner cannot leave.
  - `organizationLimit` counts only organizations the user owns or joined by accepting an invitation, not memberships someone else made for them.
  - `pendingInvitationLimit` (default 100) caps pending, unexpired invitations per organization, and `invitationResendCooldown` (default 60 seconds, `0` turns it off) spaces invitation emails from one organization to one address, across a cancel and re-invite too. A send inside the cooldown fails with `ResendTooSoonError`, which `POST /organizations/:id/invitations` and `POST /invitations/:id/deliveries` answer with `429`. `Invitation` gains an optional `sentAt`.
  - Accepting an invitation re-checks that its inviter still holds `invitation:create` and every permission of its role. A resend requires the resender to be able to grant the role, and makes them the inviter.
  
  Breaking: wire a `UserStore` into `OrganizationService.layer`, and stamp or verify-domain the users you add directly (or invite them instead).
- c1e3933: Outbound requests now go through `effect/http`'s `HttpClient` instead of the global `fetch`: the OAuth and OIDC provider endpoints (token, userinfo, JWKS), `discoverOAuthEndpoints`, `verifyIdToken`, Cloudflare Access's key set and Google One Tap's JWKS.
  
  **Breaking:** `OAuthService.layer`, `SsoService.layer`, `GoogleOneTapService.layer`, `CloudflareAccessVerifier.layer` / `make`, and the `OAuthProvider` methods, `verifyIdToken` and `discoverOAuthEndpoints` now require `HttpClient.HttpClient`. Provide `FetchHttpClient.layer` (Workers, Node and browsers) or a stub in tests.
- 2cbe703: Bound every outbound request and tighten SSO's IdP URLs.
  
  - Every request the core sends (the OAuth and OIDC provider endpoints, SSO discovery, Cloudflare Access's key set, Google One Tap, the captcha and Have I Been Pwned plugins) has a timeout over the whole exchange, body included, and a response-body cap: 10 seconds and 1 MiB by default. Provide the new `OutboundHttp.OutboundLimits` reference to change them. Redirects are no longer followed.
  - The OAuth, SSO and One Tap services now cache the JWKS `verifyIdToken` fetches: a token naming an unknown `kid` refetches at most once per 30 seconds, and a failed refetch keeps the keys already held. `RemoteJwksVerifier` keeps `effect/jose`'s own limits, and now asks `fetch` not to follow a redirect from its JWKS URL.
  - A provider's error body is logged as a warning excerpt and no longer appears in `OAuthProviderError` or `SsoError` messages.
  
  **Breaking:** SSO connections must use `https` URLs that name no private, loopback, link-local or internal host, checked at registration and before every request. Set the new `SsoConfig.allowPrivateIdpUrls: true` for an IdP on a private network.
- e5e6c5c: **Breaking:** `PhoneOtpConfig.sendOtp` now fails with `AuthError | PhoneOtpError`, not `unknown`. `smsCallbacks(...).sendPhoneOtp` already does. A custom sender that fails with another error maps it first, for example with `Effect.mapError((cause) => new PhoneOtpError({ message: "SMS send failed", cause }))`.
- 87ce3d0: `Http.make` and `Http.makeAsync` now log a warning when `signUpAttributes` names a key of `SIGN_UP_PROTECTED_ATTRIBUTES` (such as `banned` or `scimExternalId`), which a sign-up never stores, so naming it did nothing silently. With `strict: true` they refuse to start with the new `SignUpAttributesConfigError` instead. `strict` now also applies to `makeAsync` for this check.
- 8c6a234: `purgeExpired` (`./sql`, and the Alchemy packages' `purgeExpired` through it) now deletes every expiring row, not only magic links, email OTPs and rate limits: expired sessions, OAuth states, WebAuthn challenges, pending second factors, email verifications and password resets, ended or idle account-lockout counters, and email-OTP failure budgets 25 hours after their latest wrong code. `PurgeExpiredResult` reports each table, and `purgeExpiredWith` takes `accountLockoutRetention` and `otpFailureRetention`. `migrate` adds the expiry indexes and an `auth_account_lockout_attempts` table, which `registerAttempt` now writes.
  
  `purgeExpiredKV` covers every `*StoreKV` prefix the same way (`purgeExpiredKVWith` takes `otpFailureRetention`), and removes a purged token from its user's index. Expiring KV records are written in an expiry envelope, and `RateLimitStoreKV.set` keeps an entry for the TTL it is given. Records written before this read as before.
  
  `memoryAccountLockoutStore`, `memorySamlReplayStore` and `AnonymousService`'s record of completed links now drop their spent entries as they grow, so none grows without bound.
- 9bb8e23: `SessionService.validateSession` may now answer `reissued` beside the session (`Types.ValidatedSession`), for a backend whose credential changes as it validates (a sealed cookie whose access token it refreshed). The HTTP tier's session resolution, both middlewares and the device-session handlers write a reissued credential only to the response headers (the session cookie, the multi-session list, or `set-auth-token` for a bearer caller), mark the response `no-store`, and hand on only `{ session, user }`. The core's own `SessionService` never reissues, so nothing changes for it.
  
  `remoteJwksVerifier` takes `tokenType: null` to skip the `typ` check for an issuer that sets none; the issuer, signature and `exp` are still checked.
- 898eb41: The SvelteKit adapter and `Http.RemoteSession` no longer forward the browser's own `x-forwarded-for` and `cf-connecting-ip` to the auth service, since off Cloudflare the browser chose their values. They send the client address the app knows in one header instead (`x-forwarded-for` by default), which the auth service trusts with `ClientIP.trustedHeader`.
  
  - `RemoteSession.make` takes `clientAddress` and `clientAddressHeader`, and `read`, `readApiKey`, `relay` and `resolveAtEdge` take a per-call `clientAddress`. Forward the browser's headers as before with `headers: { also: ["cf-connecting-ip"] }` when an edge in front of the app sets them.
  - `relay` answers `400` without a call when the target would leave the auth service's origin (a pathname starting `//` or `/\`).
  - SvelteKit's `ActionEvent` and `HandleEvent` gain `getClientAddress`. The credential helpers send it by default (`clientAddress`, `clientAddressHeader`, and `forwardClientIpHeaders` to opt back in).
  - `handle`'s `lookup` receives the event and may answer a `SessionLookup` (what `RemoteSession.read` answers). The hook appends its `Set-Cookie` lines to the response, so the cache cookie keeps refreshing and a stale cookie is cleared, except for an API-key or bearer caller.
- c269ca8: **Breaking:** `Http.make` and `Http.makeAsync` no longer take `allowMissingClientIp`. It had stopped doing anything: with a `trustedProxy` an address is always resolved, and without one the handler refuses to start whenever an address-keyed limit is on. Remove the option; give the handler a `trustedProxy`, or serve without the IP limit with `ipRateLimit: false`.
- 7b2a431: Add one mandatory root secret that keys every server-side primitive, pepper OTPs and backup codes, hash the remaining raw tokens, and always encrypt TOTP secrets, OAuth provider tokens and JWT private keys. **Breaking.**
  
  - New `Auth.RootSecret`: `RootSecret.layerConfig` reads `AUTH_SECRET` (required, at least 32 bytes; `openssl rand -hex 32`), `RootSecret.layer(secret)` takes it directly, and both fail with `RootSecretError` when it is missing or short. HKDF-SHA256 derives one key per purpose from it. `MultiFactorService`, `OtpSecondFactorService`, `EmailOtpService`, `PhoneOtpService`, `OAuthService`, `SsoService` and `JwtService` now require `RootSecret`; provide it beside your stores:
  
    ```ts
    const services = Layer.mergeAll(MultiFactorService.layer(config), JwtService.layerFromEnv).pipe(
      Layer.provide(Layer.mergeAll(stores, Auth.RootSecret.RootSecret.layerConfig)),
    );
    ```
  
    `Testing.memoryStores` provides a fixed test secret, and `Testing.testRootSecretLayer` is that secret on its own.
  
  - Email, phone and second-factor OTPs and backup codes are stored as HMAC-SHA256 under the root secret's pepper rather than a bare SHA-256 digest. `EmailOtp.hashOtp` is removed; `hashBackupCode` remains as the legacy digest.
  - Change-email and account-deletion tokens, pending second-factor challenges and the OAuth and SSO `state` are stored as their SHA-256 digest. The PKCE `code_verifier` is derived from the `state` under the root secret and no longer stored; `OAuthProvider` gains `usePKCE`.
  - TOTP secrets, OAuth provider tokens and JWT private keys are always sealed with AES-256-GCM, with the purpose and row as associated data, as `v2.` + base64url. `TWO_FACTOR_ENCRYPT_SECRET`, `OAUTH_ENCRYPT_TOKENS_SECRET` and `JWT_ENCRYPT_PRIVATE_KEY_SECRET` (`encryptSecret` / `encryptTokens` / `encryptPrivateKey: { secret }`) now override one purpose's key instead of switching encryption on; a custom `{ cipher }` keeps its own format.
  - `Cipher.secretSealer`, `Cipher.cipherSealer` and `Cipher.SEALED_PREFIX` are new.
  
  Migration: no schema changes. Set `AUTH_SECRET` before deploying. Existing rows stay readable while they are rewritten: a value without the `v2.` prefix is opened with the override secret's earlier cipher when one is set and is otherwise read as plaintext, and the next write seals it. Backup codes stored under their SHA-256 digest still redeem. OTPs, OAuth states, pending second-factor challenges and change-email and account-deletion links that are live at the upgrade stop verifying; users request new ones.
- e5e7a09: Every error is now a `Schema.TaggedError` class instead of a `Data.TaggedError`. Tags, fields and `code`s are unchanged, but constructing an error now validates its fields, and each class has a schema you can encode or decode it with. `CloudflareAccessFailure` is now a schema as well as a type.
- d95f411: SCIM now writes only to users the connection's organization manages, and only to addresses on its verified domains. A connection still reads and lists every member, but changing `userName`, `emails`, `displayName` or `externalId` needs the organization to manage the user (it created them through SCIM or SSO, or their primary email is on one of its verified domains); otherwise the answer is `400 mutability`. Every address SCIM claims must be on a verified domain (`400 invalidValue`, nothing written), and an address off them is never unclaimed. `active: false` or `DELETE /Users/:id` on a member the organization does not manage deactivates only the membership, not the account. Users SCIM creates carry the `provisionedBy` stamp.
  
  Breaking: provide an `OrganizationDomainStore` and verify the organization's domains before upgrading, or SCIM refuses to create users.
- 8e0db08: A signed-in account without a password can set one through `EmailPasswordService.changePassword` and `PATCH /users/me/password` by omitting `currentPassword`, on its own non-impersonation session created within the new `EmailPasswordConfig.reauthenticationMaxAge` (default 5 minutes); the new password runs the `beforeSetPassword` hooks and other sessions are revoked as for a change. `currentPassword` is now optional on `ChangePasswordInput` and the wire payload. An account that has a password still needs it: omitting it fails with `ReauthenticationRequiredError` (`403`, `REAUTHENTICATION_REQUIRED`), which joins `changePassword`'s error channel.
- 1bb5c77: SSO sign-ins are now bound to the browser that started them, and the SAML ACS works cross-origin.
  
  - `POST /sso-authorizations` sets a pre-login cookie, `<name>_sso_state` (`HttpOnly`, `SameSite=None; Secure`, ten minutes), holding the round-trip state. `POST /sso/callback` answers `400` unless the request carries the cookie for its `state`, and the SAML ACS refuses an SP-initiated response unless the cookie holds that request's `RelayState`. An attacker can no longer finish the IdP leg as themselves and have a victim's browser complete it (login CSRF). Both clear the cookie when they sign the user in.
  - `POST /oauth2/token`, `POST /register` and `POST /sso/saml/acs/:providerId` are exempt from the Origin check: cross-site callers post to them by design, and each carries its own proof. Before, the IdP's form POST to the ACS was refused with `403` unless the IdP's origin was in `trustedOrigins`, which trusted it on every endpoint. Remove an IdP origin you added there for SAML.
  - `SsoService.handleSamlCallback` takes an optional fourth argument, `{ browserState }` (`SamlCallbackOptions`): when given, a response that answers a request is accepted only if `browserState` equals that request's `RelayState`. IdP-initiated responses (`allowIdpInitiated`) are not checked, since no browser holds a state for them, and the `allowIdpInitiated` docs no longer claim `InResponseTo` prevents login CSRF.
  
  **Breaking:**
  
  - The SAML ACS answers `303` instead of a JSON body: to `sso.redirectTo` (default `/`) with the session cookie, or to `sso.errorRedirectTo` (default `redirectTo`) with `error=access_denied`, `temporarily_unavailable` or `server_error`. A sign-in that owes a second factor goes, with no session, to `sso.secondFactorRedirectTo` (default `redirectTo`) with the challenge in the fragment, `#second_factor=<token>&expires_at=<ms>`, for `POST /second-factor-challenges/verifications`. Configure them with the new `sso` option of `Http.make` and `Http.makeAsync` (`SsoRedirectConfig`), the fourth argument of `groupLayers` or the third of `authGroupLayer`.
  - `Http.ssoAuthorizationsGroupLayer` is now a function, `ssoAuthorizationsGroupLayer(cookie?, multiSession?)`, so it names the same cookie as `authGroupLayer`. Pass it the same cookie config.
  - A host that serves `POST /sso/callback` from its own page must let the browser send the pre-login cookie (same site, or `credentials: "include"`, as the browser client already does).
- 05adb89: SSO now signs in only users the connection's organization manages. An asserted email must be on one of the organization's verified domain claims, or belong to a user that organization's SSO provider or SCIM connection created; any other address fails with `SsoError` before an account is created, proved or signed in. A connection without an organization is bound to its own `domain` and to the users it created. Users SSO creates carry a `provisionedBy` stamp (`Auth.ManagedUser.PROVISIONED_BY_ATTRIBUTE`, now one of `SIGN_UP_PROTECTED_ATTRIBUTES`), and `OAuthCreateUserInput` takes optional `attributes` to carry it. The new `Auth.ManagedUser` namespace exports the rule (`isManagedUser`, `isManagedBy`, `verifiedDomains`, `provisionedBy`).
  
  An OIDC connection now requires `email_verified: true`; a profile without the claim is refused unless the connection is registered with `requireEmailVerified: false` (also accepted by `POST /sso-providers`).
  
  Breaking: an organization's SSO connection stops signing in addresses outside its verified domains. Claim and verify the organization's domains before upgrading.
- afa3c31: `SsoService` resolves its stores when its layer is built, as the other services do: `SsoService.layer` and `Sso.make` now require `OAuthStateStore`, `OAuthUserStore`, `IdentifierStore`, `UserStore`, `SessionService` and `EmailPasswordStore`, and `signIn`, `handleCallback` and `handleSamlCallback` require nothing per call. Provide those services to the layer rather than around each call.
- 4148b2a: Deleting a user deletes their organization memberships, and never leaves an organization without an owner.
  
  - Every path that deletes a user (`AdminService.removeUser`, `AccountManagementService.confirmAccountDeletion`, `AnonymousService.linkAccount`, `UserService.deleteUser` and `AccountDeletion.deleteUser`) now deletes the user's organization and team memberships, when an `OrganizationStore` is in the context, before the identifiers and the user row.
  - **Breaking:** a user who is the last active owner of an organization that still has other members is refused with the new `LastOrganizationOwnerError` (code `LAST_ORGANIZATION_OWNER`), naming the organization, before anything is deleted; `confirmAccountDeletion` and `linkAccount` check it before their app callbacks. Each of those methods' error channels gains it, and `DELETE /admin/users/:id` and `POST /account-deletions/redemptions` answer it with `409`.
  - The new `OrganizationOwnerRole` reference (default `owner`) names the owner role, both for `OrganizationService` (what creators get and the last-owner checks guard) and for the purge. An app with a custom owner role provides the reference.
  - **Breaking:** `OrganizationConfig.creatorRole` is deprecated. A value other than `OrganizationOwnerRole`'s makes `OrganizationService`'s layer build die with the new `OrganizationConfigError`; move a custom owner role to the reference.
- d863f61: WebAuthn supports only `none` attestation, and now says so. `RegistrationChallenge` carries `attestation: "none"` to pass to `navigator.credentials.create()`, and `WebAuthnConfig.attestation` accepts only `"none"` (the default): `"indirect"`, `"direct"` or `"enterprise"` makes the `WebAuthnService` layer build die with the new `WebAuthnConfigError`, since attestation statements are never verified.
- e089e8c: WebAuthn credentials keep their backup flags and AAGUID. `WebAuthnCredential` gains `backupEligible`, `backupState` and `aaguid` (a lowercase hyphenated UUID), set at registration. `verifyAuthentication` refuses an assertion whose backup eligibility differs from the stored one (WebAuthn Level 3 §6.1.3) and records the backup state on each sign-in; a credential stored before the flags were has them recorded by its next sign-in.
  
  Breaking for a `CredentialStore` you implement: it must persist the three fields, which `Testing.credentialStoreConformance` now checks. `./sql` keeps them in a new table, `auth_webauthn_credential_flags`, which `migrate` creates, so D1 and Alchemy Postgres deployments get it the same way.

### Patch Changes

- 839deb6: The `Guard` errors (`Unauthorized`, `Forbidden`) and the HTTP-boundary error classes in `./http` (`Conflict`, `BadRequest`, `NotFound`, `TooManyRequests`, `InternalServerError`, `OAuthError`, `OAuthInvalidClient` and the five `Scim*` errors) now carry a type brand, so TypeScript no longer accepts a structurally similar value where one of them is expected.
- afa3c31: `PATCH /users/me/password` (`changePassword`) goes through the application's `EmailPasswordService`, so its configuration applies, rather than a default-configured one built per request that needed `EmailPasswordStore` and `UserStore` outside `AuthServices`.
- f546e14: `POST /email-verifications` hands an unverified account's send to the `DeliveryScheduler` instead of awaiting it, so neither the mail provider's round trip nor its failure (formerly a `500`) tells an unverified account from an unknown or verified address. A password-reset request for an unknown address now makes the same two store writes as one for a known address, of a marker row whose token nobody holds; `resetPassword` refuses a marker, and a repeat request replaces it.
- 6ed0d73: `Http.make` and `Http.makeAsync` take a `services` layer that can fail, as they already handled at runtime: a failed build makes `make` throw, or `makeAsync` reject, with its failure.
- e9c5876: Import every Effect module from its own entry point (`effect/Effect`, `effect/Layer`, …) rather than the `effect` barrel. The emitted `dist/` and `.d.ts` change their import specifiers only; no API or behaviour changes.
- bdda509: The first proof of an email address now deletes the consents the account's earlier holder gave OIDC clients (`OidcConsentStore.deleteByUserId`), beside its OIDC tokens, so a client asks the prover for consent again instead of inheriting it. `FirstProofCredentials` gains `oidcConsents`, which `firstProofServices` resolves from the context when an `OidcConsentStore` is there.
- 9f9c278: A replayed OIDC refresh token now revokes its family the same way a lost rotation race does, revocation marker first, so a rotation still in flight when the replay arrives loses its new tokens too.
- 4481724: Document the CPU cost of `pbkdf2Hasher`'s default 600,000 iterations on Cloudflare Workers (about 75 ms per hash or verify, more than the Free plan's 10 ms), and that the scrypt verifier's default needs a Workers isolate's whole 128 MiB. The workerd suite now hashes and verifies at the PBKDF2 default.
- 36828f4: `rateLimiterPersistenceLayer` now applies a rule's `blockDurationMs`: the first refusal opens a block under `<key>:blocked` in the same `effect/persistence` store, and the key is refused (with `retryAfter` the time left on the block) until it ends, even after its window resets. Before, every documented block, the `Http.make` defaults and `RateLimitPresets` included, was silently dropped and callers were only limited to N per window. Every `RateLimitError` a limiter raises now carries the fixed message `RATE_LIMIT_EXCEEDED_MESSAGE` ("Rate limit exceeded"), so a `429` no longer names the internal key, the client address or a device user code; the key stays on the error's `key`. The README's rate-limit example now counts.
- 8024bd1: `Http.RemoteSession`'s `read`, and `resolveAtEdge` through it, no longer hand `Set-Cookie` lines to a caller carrying an API key or a bearer token, matching `relay`. Every `credentials.apiKeyHeaders` name is now forwarded on every call, so a key header can no longer be forwarded without counting as a machine credential.
- e803edb: Two SAML replay fixes.
  
  - `SsoService` keeps a spent assertion's replay record until its `NotOnOrAfter` plus `samlClockSkewMs`. The verifier accepts an assertion until then, but the record expired at `NotOnOrAfter`, so a captured assertion could be replayed during the skew window (3 minutes by default) when no request had to be spent.
  - The `/saml` verifier takes `InResponseTo` only from signed content: the assertion's `SubjectConfirmationData`, or the `Response` attribute only when the Response signature is required (`wantAuthnResponseSigned`). Before, when the signed assertion named no request, the value came from the unsigned `Response` attribute, so an attacker could wrap such an assertion with the id of an `AuthnRequest` they had started and get past `allowIdpInitiated: false`. Such a response now reads as unsolicited, and is refused unless `allowIdpInitiated` is on.
- 5854245: The HTTP tier's schemas, the session cookie cache, the CAPTCHA answer and policy attribute values decode numbers with `Schema.Finite`, so `NaN` and the infinities (and their string encodings) are refused, and the OpenAPI document describes those fields as plain JSON numbers.
- ce726c4: Share the error mapping that repeated across the legacy session endpoints and sign-in services. An SSO callback refused by a rate limit now answers its `429` with the `RATE_LIMIT_EXCEEDED` code, as every other sign-in does; nothing else changes.
- cbbacba: Shorten each package README to what the package is, how to install it, one example, its entry points and links. The detail moved, unchanged, to guides under `docs/guides/` in the repository: getting started, authorization, sign-in methods, abuse protection, the HTTP API, storage, the browser client reference, SAML, testing, Drizzle, Svelte, SvelteKit, Alchemy and Argon2id.
- 5e2f119: Shorten the module doc comments to a few lines each. Consumer detail they held now sits on the export it describes: the `SamlVerifier` checks, what a `defineSchema` table must satisfy, and runnable examples on `Guard.requireSystem`, `OwnedAccess.make`, `Delivery`, `TrustedDevice`, `Messages`, `OrganizationEntities` and `RateLimitPersistence`.

## 0.8.0

### Minor Changes

- f3e1da7: Add an Argon2id password hasher to the core over `effect/crypto`'s `Password` service: `Password.argon2idHasherLayer(options?)` (a `Layer<PasswordHasher, never, Kdf>`) and `Password.argon2idHasher(passwords, options?)`, with `argon2DefaultProfile`, `argon2ServerProfile` and `argon2DefaultVerifyLimits`. Provide `NodeCrypto.layerKdf` from `@effect/platform-node` or `@effect/platform-bun` (Node.js 24.7+ or Bun 1.4+). Hashes are the same `$argon2id$v=19$…` PHC strings effect-auth-argon2 writes, so stored hashes verify unchanged; a stored hash over the verify ceiling is refused before the KDF runs.
  
  **Breaking:** the core's `effect` peer is now `^4.1.5`, the release that added `effect/crypto`'s `Password` module. effect-auth-alchemy-cloudflare and effect-auth-alchemy-postgres raise their `effect` peer to `^4.1.5` with it.
  
  effect-auth-argon2 stays the Argon2id for Cloudflare Workers and other runtimes whose `Kdf` has no Argon2id; its docs now say so.

### Patch Changes

- 7635b1e: `Http.make` and `Http.makeAsync` refuse a `trustedProxy: { hopCount }` that is negative or not an integer with `ClientAddressConfigError` at startup, instead of starting a handler that resolves no client address and refuses every rate-limited request. `resolveClientIP` now canonicalises the socket address the way it reads a header entry (RFC 5952 for IPv6, dotted IPv4 for an IPv4-mapped address, no zone ID), so one IPv6 visitor gets one rate-limit key whichever path the address came by.
- 3fa7b9a: A provider response body that can't be read or isn't what it must be now fails with `OAuthProviderError` instead of dying. That covers a non-JSON 2xx token, user info, JWKS or OIDC discovery body, and a failed read of an error body. The token endpoint's response (code exchange and refresh) is decoded rather than cast: `access_token` is required, `expires_in` may be a number or a numeric string, `scope` a string or an array (joined with spaces), optional members may be `null`, and a missing `token_type` reads as `Bearer`. A 2xx token body without `access_token` is now refused instead of flowing on with `undefined` fields.
- 7d4de4b: `UserService.updateUserAttributes` refuses the ban keys (`banned`, `banReason`, `banExpires`), the SCIM keys (`scimUserName`, `scimDeactivated`, `scimExternalId`) and `isAnonymous` with `InvalidInputError`, as sign-up already strips them, whatever `serverOnlyAttributes` says. Before, a server-side caller could clear a ban by writing `banned: false`. `AdminService`, `ScimService` and `AnonymousService` keep writing these keys through `UserServiceStore`.

## 0.7.0

### Minor Changes

- db2a726: Slide a session's expiry atomically. **Breaking for bring-your-own `SessionStore`s:** the contract gains a required `touch(sessionId, { lastActivityAt, expiresAt })`, which sets those two fields, and nothing else, on a session that still exists and has not expired at `lastActivityAt`, and returns the stored session, or `null` when none matched. `SessionService.validateSession` now refreshes through it instead of writing the whole session back from its read. Before this, the refresh undid a concurrent change to the session's attributes (an organization switch, an elevation), and a store whose `update` upserts brought back a session signed out meanwhile. A session revoked between the read and the refresh is now refused with `SessionNotFoundError`. `SessionTouch` is exported.
  
  `./sql` implements `touch` as one `UPDATE … WHERE … RETURNING`, and the memory stores in `./testing` implement it too. `sessionStoreConformance` gains cases for it.
  
  effect-auth-drizzle's `SessionStore` implements `touch` as one guarded `UPDATE`, then reads the row back when the driver's affected-row count shows a match, so it needs no `RETURNING` on MySQL. On MySQL that count must be the matched rows, which is mysql2's default.
- 93a9153: Delivery now goes through [effect-connect](https://github.com/thomasfosterau/effect-connect). The core depends on `@thomasfosterau/effect-connect`, and `EmailSender.layerConnect({ from, render? })` / `SmsSender.layerConnect({ from?, render? })` (and `fromConnect`) build the seams over any effect-connect `EmailService` / `SmsService`; a provider failure is an `AuthError` carrying the provider's error as `cause`. `defaultEmailRender` and `defaultSmsRender` are the purpose-keyed fallback renderers, and `RenderedEmail`, `ConnectEmailSenderConfig` and `ConnectSmsSenderConfig` are exported.
  
  `@thomasfosterau/effect-auth-resend` and `@thomasfosterau/effect-auth-twilio` are discontinued and get no further releases. Replace `Resend.layer({ apiKey, from, render })` with `EmailSender.layerConnect({ from: { email, name }, render })` over `@thomasfosterau/effect-connect-resend`'s `layer({ apiKey })`, and `Twilio.layer({ accountSid, authToken, from, render })` with `SmsSender.layerConnect({ render })` over `@thomasfosterau/effect-connect-twilio`'s `layer({ accountSid, authToken, from })`, providing `FetchHttpClient.layer` beneath them.

## 0.6.0

### Minor Changes

- c5bf0f2: Spend API key uses atomically. **Breaking for bring-your-own `ApiKeyStore`s:** the contract gains a required `recordUse(id, use)`, which spends one use in one atomic step and returns the stored record, or `null` when the key is unknown, disabled, expired, exhausted, or its refill baseline moved. It changes only `remaining`, `lastRefillAt`, `lastUsedAt` and `updatedAt`. `ApiKeyService.verify` and `verifyWithRateLimit` now spend through it instead of writing the whole record back from their read. Before this, a verify in flight undid an owner's concurrent disable, permission change or new expiry, and concurrent verifies of a key with one use left all passed. When the spend loses a race, the service re-reads the key and re-checks it.
  
  `./sql` implements `recordUse` as one `UPDATE … WHERE … RETURNING`, and the memory stores through the new `applyApiKeyUse`, which is the contract as a pure function. `apiKeyStoreConformance` gains cases for `recordUse`, a concurrent one included.
  
  effect-auth-drizzle's `ApiKeyStore` implements `recordUse` as one guarded `UPDATE` with `remaining` computed in SQL, then reads the row back when the driver's affected-row count shows a match, so it needs no `RETURNING` on MySQL. On MySQL that count must be the matched rows, which is mysql2's default.
- 1704b6b: Spend every single-use token atomically. Concurrent redemptions of one magic link, password-reset or email-verification token, one-time token, OIDC authorization code or consent request, or pending second-factor challenge could all succeed (two sessions, two password writes, two token sets for one code), two concurrent refreshes could fork an OIDC refresh family, and one TOTP or backup code could be accepted twice across challenges.
  
  **Breaking for bring-your-own stores.** `EmailVerificationStore`, `PasswordResetStore`, `MagicLinkStore`, `OneTimeTokenStore`, `OidcCodeStore`, `OidcTokenStore` and `PendingMultiFactorStore` gain a required `consume(key)`: an atomic get-and-delete that returns the record, or `null` when there is none, so of concurrent callers only one receives it. `MultiFactorStore` gains the required compare-and-sets `useTotpCounter(userId, counter)` and `useBackupCode(userId, codeHash)`, which resolve to whether the call spent the step or code and never recreate a deleted enrolment. `get` and `delete` stay. The services spend with these and refuse a `null` or `false` as an invalid token or code; the refresh grant answers a token a concurrent refresh rotated first with `invalid_grant`. `EmailVerificationService.burnToken` now fails with `EmailVerificationError` when the token is already spent.
  
  `./sql` implements each `consume` as one `DELETE … RETURNING` and the two spends as compare-and-set `UPDATE … RETURNING`s (D1 and Alchemy Postgres included); the `KeyValueStore` stores serialize `consume` under a store-owned semaphore (atomic per process only); `Testing.memoryStores` implements them all. effect-auth-drizzle's `EmailVerificationStore` and `PasswordResetStore` implement `consume` on every dialect by reading the row, deleting it and returning it only when the `DELETE` reports an affected row (MySQL has no `RETURNING`). `./testing` adds `magicLinkStoreConformance`, `oneTimeTokenStoreConformance` and `oidcCodeStoreConformance`, and the email-verification, password-reset, OIDC-token, pending-multi-factor and multi-factor suites gain concurrent-redemption cases.
- 1a1bb2d: Add `CloudflareAccess`, a verifier for the identity Cloudflare Access forwards. `CloudflareAccessVerifier` checks the `Cf-Access-Jwt-Assertion` header (and, opt-in, the `CF_Authorization` cookie) against the team's key set: RS256 only, a published `kid`, the team's `iss`, the application's AUD tag in `aud`, and `exp` / `nbf` within a clock tolerance. Keys are cached and refetched on rotation at most once per interval. `findUser` maps a verified user identity to the owner of a verified email identifier, and `userContextLayer` provides it as `CurrentUser`, `CurrentPrincipal` and `CurrentCredential` (service tokens are `machine`).
- d8c7881: Count guesses before comparing them. Email and phone OTP verification, `OtpSecondFactorService.verify`, `MultiFactorService.verifyTotp` / `verifyBackupCode` and `AccountLockoutPlugin` used to read the attempt count, compare the code or check the password, and count only afterwards. A burst of parallel requests all read the count before any of them raised it, so each request got a comparison even when the store's increment was atomic. With a cap of 3, a few hundred concurrent requests got a few hundred guesses at the code, and the lockout let a burst through in place of 5 password guesses per window. Each one now takes an atomic count first and refuses an attempt uncompared once that count passes the cap. `AccountLockoutPlugin` now acts on the record `registerAttempt` returns.
  
  **Breaking for bring-your-own stores:**
  
  - `EmailOtpStore.incrementAttempts` and `PhoneOtpStore.incrementAttempts` now return `number | null`. They return `null` when the pair has no code, where they used to fail with `AuthError`.
  - `OtpSecondFactorStore` gains a required atomic `incrementAttempts(pendingToken) → number | null`.
  - Every attempt counter (these, `PendingMultiFactorStore.recordFailedAttempt` and `AccountLockoutStore.registerAttempt`) must be one atomic increment.
  
  `./sql`'s and the memory stores' counters already were atomic. The `KeyValueStore` defaults now run `EmailOtpStore.incrementAttempts` and `PendingMultiFactorStore.recordFailedAttempt` under a per-store semaphore, which makes them atomic within one process. The OTP and pending multi-factor conformance suites gain concurrent-count cases.
- 167ef03: Store faults now fail closed in the HTTP tier. This changes what an app sees during a store outage.
  
  - **A session-store or user-store fault is a logged `500`, never a `401`.** Only a session that is absent, expired, banned or whose user no longer exists (or one a hook denies) is `401`. Before, any fault answered `401 Invalid or expired session` with nothing logged, which the browser client read as a sign-out. This covers `Http.make`'s handlers (`GET /sessions/current` and every authenticated route, the device-session list and switch, `GET /oauth2/authorize`) and `AuthMiddleware` in an app's own `HttpApi`, which now declares `InternalError` beside `UnauthorizedError`.
  - **`OptionalAuthMiddleware` fails on a fault instead of serving the caller as anonymous.** An absent or refused session is still anonymous. To degrade a fault to anonymous, pass `onDegraded` as `Http.optionalLayer(config, { onDegraded })`'s new second argument; it receives the fault's `Cause`, as `SessionResolution.resolveFailOpen`'s callback does. The middleware now declares `InternalError`.
  - **The per-endpoint IP limit refuses a request when its `RateLimitStore` errors**, with a logged `500`, where it used to serve the request unlimited and silently. `ipRateLimit: { onStoreError: "fail-open" }` restores the old behaviour, with a logged warning per request, like `AccountLockoutPlugin`'s option of the same name.
  - **`SessionService` logs a failed session refresh write or expired-session delete** as a warning instead of ignoring it.
  - **`SessionService.layer` / `make` dies with the new `SessionConfigError`** when `sessionExpiresIn.activePeriod` or `idlePeriod` is not a finite, positive number, or `updateAge` is not a finite number of 0 or more. A `NaN` period (from an unset `Number(env)`, for example) used to issue sessions that never expired.
- fa1eacb: Require Node.js 22 or later (`engines.node` is now `>=22`); Node.js 20 is end-of-life.

### Patch Changes

- 93c2ff0: Tighten doc comments: drop history and issue references.
- a25f872: Read role names, attribute paths and model ids only as a record's own keys. A member role named `constructor`, `__proto__` or another `Object.prototype` member is now an unknown role, so its permission checks deny instead of failing with a defect, and `setDefaultRole` and `addMember` refuse it. In the authorization kernel, `Condition.has` and `Condition.attr` treat such a path segment as absent, `Entity.getAttribute` returns `null` for it, `Rbac.entities` gives such a role no inherited parents, and `AuthorizationModel.validatePolicies` reports such an action, entity type or attribute as undeclared.

## 0.5.2

### Patch Changes

- 3300e56: `./sql` store reads failed on a real PostgreSQL server (#766). `@effect/sql-pg` returns a `BIGINT` column as a JavaScript `bigint` and node-postgres as a decimal string, but the stores expected a `number`: session, user and identifier reads failed with `stored instant did not decode`, and the WebAuthn challenge, email verification, rate-limit, OAuth state, API key and other stores handed back `bigint` or string timestamps where their contracts promise a `number`. Every row read now decodes the schema's `BIGINT` columns from a `number`, a `bigint` or a canonical decimal string into a safe integer, and fails with `AuthError` on anything else (no `NaN`, no rounding past `Number.MAX_SAFE_INTEGER`). SQLite, Cloudflare D1 and PGlite were not affected.

## 0.5.1

### Patch Changes

- 6a451ad: Cancel every response body that is not read, since under workerd an unread body holds the request's I/O open until it is cancelled: the Resend and Twilio senders now cancel a 2xx body (they already cancelled a redirect's), and cancel an error body they stopped reading at the excerpt limit without letting a failed cancel turn the `AuthError` into a defect; `Http.RemoteSession`'s `read` and `readApiKey` cancel the body of a `401` and of any other non-`200` answer. A cancel that fails is dropped and never replaces the outcome.
- 6a451ad: `generateJwsKeyPair` now throws an `AuthError` when the exported public JWK lacks a member its key needs (`kty`, `crv`, `x`, and `y` for ES256), rather than return a key no verifier can use; `JwtService` reports it as the `JwtError` it raises for any key-generation failure (#748).
- 6a451ad: More answers are `Cache-Control: no-store` (#628 follow-ups): `POST /device/code` (the device code), the second-factor challenge a `POST /sessions` answers, `POST /oauth2/consent` (the redirect carries the authorization code), and the per-caller single-use `POST /sso-authorizations` state and `POST /google-one-tap-nonces` nonce. Under `Http.make`, every answer of `POST /oauth2/token` and `POST /device/token` is `no-store`, including the `400` for a payload that does not decode (RFC 6749 §5.2). `Http.RemoteSession.relayResponse` marks a response `no-store` when it strips its `Set-Cookie` for an API-key or bearer caller.

## 0.5.0

### Minor Changes

- efad4fb: Resolve an API key over the HTTP tier and across a service binding (#730).
  
  - **New endpoint, `GET /api-keys/current`.** It is JSON:API and mounted with the `api-keys` group; without an `ApiKeyService` it answers `404`.
    - It reads the key from an API-key header, never from the URL: `cookie.apiKeyHeaders` on `Http.make`, default `x-api-key`.
    - It verifies the key with `ApiKeyService.verifyWithRateLimit` and no required permissions.
    - It answers the `api-keys` resource, never its hash or plaintext, with its `user` in `included` and `Cache-Control: no-store`.
    - The key wins over any cookie or bearer token on the request.
    - An unknown, disabled, expired or exhausted key gets one identical `401`, and the reason is logged server-side only.
    - Only a real key over its own `rateLimit` gets `429` with `Retry-After`.
  - **Each resolution consumes one use of the key**: `remaining` decrements and `lastUsedAt` moves. A non-consuming check is #645.
  - **New default rate-limit rule.** `defaultEndpointRules` gains one for the endpoint: 300 requests a minute per client address, then a 5-minute block.
    - It counts every request before the key is read, refused and resolved ones alike.
    - A request it refuses spends no use of the key.
    - Override it with a rule ahead of `...defaultEndpointRules`; the first match wins.
  - **Behaviour change in `RemoteSession`.** `resolveAtEdge` and `resolveAtEdgeFailOpen` now resolve a request that carries an API key through `GET /api-keys/current`, to `{ session: None, user, apiKey, credentialClass: "machine" }`.
    - The cookie is not forwarded on that call.
    - A request carrying a key **and** a session cookie or bearer token used to resolve through the cookie or token. It now resolves the key.
    - If the auth service has no `ApiKeyService`, that call answers `404`. `resolveAtEdge` then fails closed with a `RemoteSessionError` (`status: 404`), and `resolveAtEdgeFailOpen` degrades to anonymous. Neither falls back to the cookie.
    - A key over its own per-key limit reaches the edge as a `RemoteSessionError` with `status: 429`: `resolveAtEdge` fails with it, and `resolveAtEdgeFailOpen` degrades to anonymous.
    - New API: `RemoteSessionResult.user` / `apiKey`, a `RemoteApiKey` type, `RemoteSessionClient.readApiKey` and `fromApiKeyDocument`.
  - **Fix in `ApiKeyService.verifyWithRateLimit`.** It now runs the enabled, expiry, remaining-uses and permission checks before it consumes the key's per-key rate-limit token.
    - A disabled, expired, exhausted or under-permitted key is refused with that reason even when it is over its limit. It used to be refused as `Rate limit exceeded`, which told a revoked-but-real key apart from an unknown one.
    - A refused attempt no longer spends a token from the key's bucket.
  - **A banned or SCIM-deactivated owner's key is refused (#755, in part).** `ApiKeyService.verify` and `verifyWithRateLimit` answer `Invalid API key` (`reason: "invalid"`) for a key whose owner is currently banned (`isBanned`: `banned`, an unlapsed `banExpires`) or SCIM-deactivated (`isScimDeactivated`), as they already did for an owner that no longer exists (#601).
    - It is decided at lookup, before the per-key limit and before a use is spent. So such a key gets the unknown-key `401` from `GET /api-keys/current` whether or not it is over its limit, and a refused call spends neither a use nor a bucket token.
    - `isBanned`, `isScimDeactivated` and `SCIM_DEACTIVATED_ATTRIBUTE` now live in a new internal `UserStanding.ts` and are re-exported, unchanged, from `Admin.ts`, `Scim.ts` and the root.
  - **Type narrowing in `ApiKeyService.verifyWithRateLimit`.** It now declares `R = never` instead of `RateLimitStore`, as every service method does; it never read the store from its context.
    - Callers keep compiling.
    - It breaks only a hand-written `ApiKeyService` implementation whose `verifyWithRateLimit` requires `RateLimitStore`.
  - **Smaller additions:**
    - `ApiKeyVerifyResult` gains `reason` (`ApiKeyRefusal`) and, for `rate-limited`, `retryAfter`.
    - `SessionResolution.ResolveWithOptions` gains an optional `resolved` predicate.
    - `./client/testing`'s `makeServerFixture` gains `apiKeys`, `layer`, `cookie` and `rateLimitStore` options, and returns `apiKeyRecords`.
    - `Http.ResolvedCookieConfig` (exported, marked internal) gains a required `apiKeyHeaders` field. `resolveCookieConfig` fills it in; only a hand-built value of the type needs it added.
- c0f9b73: Bounded purges for a cron with a CPU budget (#729). `@thomasfosterau/effect-auth/sql` adds `purgeExpiredWith({ limit })`: `purgeExpired` with each table's `DELETE` capped at `limit` rows (magic links, email OTPs and rate-limit rows alike), reporting the counts so a caller can loop until they are `0`. `RateLimitStore.purgeExpired(tables, { limit })` in `@thomasfosterau/effect-auth-drizzle` caps its `DELETE` the same way on PostgreSQL, SQLite and MySQL (through a derived table, which MySQL accepts inside `IN`) and still returns nothing. Omitting `limit` keeps the unbounded purge; a `limit` that is not a positive integer fails with `AuthError`.
- ca639d5: Deleting a user now deletes everything the account holds (#601). `AccountManagementService.confirmAccountDeletion`, `AdminService.removeUser`, `AnonymousService.linkAccount` and `UserService.deleteUser` run one purge: every user-keyed credential and token store present where the service's layer is built deletes that user's rows (OAuth links and their provider tokens, passkeys, API keys, the TOTP enrolment and backup codes, trusted devices, OIDC-provider tokens and consents, pending password resets, email verifications and account-management tokens), the unspent magic links and email / phone one-time codes sent to the user's addresses are deleted (keyed by address, they would otherwise sign their holder into the next account to claim it), then the sessions are revoked, then the identifiers are deleted (`removeUser` used to leave them, so the address stayed claimed; it can now sign up again), and the user row goes last, so a failure leaves the user rather than rows naming a missing one. No foreign keys are added; wrap the call in your stores' transaction (`sql.withTransaction` on `./sql`) to make it atomic. `ApiKeyService.verify` and `verifyWithRateLimit` now answer `Invalid API key` for a key whose owner no longer exists.
  
  Breaking for bring-your-own stores and for layer wiring:
  
  - `ApiKeyStore`, `OAuthAccountStore`, `MultiFactor.CredentialStore` and `OidcConsentStore` gain a required `deleteByUserId(userId)`, which deletes that user's rows only (a no-op for a user with none). `MultiFactorStore.delete(userId)` is its per-user delete, unchanged.
  - **`ApiKeyService` now requires `UserStore`** in its layer's context (it reads the key's owner on every verify). `Testing.apiKeyServiceLayer` takes `users` (seed the owners of the keys a test verifies) and provides `UserStore`.
  - **`UserService.deleteUser` now deletes the whole account**, through the new `AccountDeletion` service: provide `accountDeletionLayer` (it needs `UserServiceStore`, `IdentifierStore` and `SessionService`, and clears whichever credential stores are in its context) where `UserService` is built. Without it, `deleteUser` fails with `AuthError` and deletes nothing; it no longer deletes the user row alone.
  - `./sql`: `UserServiceStore.delete` also deletes the user's `auth_user_roles` rows, in one transaction; the API key, OAuth account and passkey stores implement `deleteByUserId`.
  - `./testing`: `memoryStores` also provides `UserServiceStore`, `CredentialStore` and `AccountManagementStore` (`memoryUserServiceStore`, `memoryCredentialStore`, `memoryAccountManagementStore`), and new conformance suites check every per-user delete: `oauthAccountStoreConformance`, `credentialStoreConformance`, `multiFactorStoreConformance`, `trustedDeviceStoreConformance`, `oidcTokenStoreConformance`, `oidcConsentStoreConformance`, `emailVerificationStoreConformance`, `passwordResetStoreConformance`, `accountManagementStoreConformance`, and a case in `apiKeyStoreConformance`.
  
  `@thomasfosterau/effect-auth-drizzle`: `ApiKeyStore` implements `deleteByUserId` (one `DELETE`), as the core contract now requires.
- 6f37516: `redeemOneTimeTokenForSession` now refuses a token whose subject `UserStore` no longer finds (a deleted user), with the same `OneTimeTokenError` as an unknown token, instead of minting a session for it; it therefore requires `UserStore` (which `SessionService.layer` already needs). The "Deleting a user" README section now lists one-time tokens and by-email organization invitations among the records left to expire, and says what happens to a store missing from the deleting layer's context and to a deletion that fails after the identifiers are gone (#601).

### Patch Changes

- 1f75f76: Every response carrying `Set-Cookie` is now sent with `Cache-Control: no-store` (#628), whether `Http.make` serves it or `Http.RemoteSession.relayResponse` / `withSetCookie` relays it: sign-in, sign-up, sign-out and the other cookie-clearing answers, and the `GET /sessions/current` that refreshes the session-data cache cookie. An existing `Cache-Control` with `no-store` is kept; one without it keeps its directives and gets `no-store` appended. The responses that hand a credential over without a cookie are `no-store` too: `GET /sessions/:id`, `POST /tokens`, `POST /api-keys`, `POST /oauth-clients`, `POST /multi-factor-enrollments`, `POST /backup-code-sets`, `POST /device/token`, `POST /oauth2/token`, `GET /oauth2/userinfo` and `POST /register`.
- 05f7c10: `Http.RemoteSession`: a first sign-in through `relay` now signs the browser in (#619). `relayResponse` (and `relay`, which applies it) used to pass `Set-Cookie` on only when the inbound request already carried a session or cache cookie, so a browser signing in for the first time got a `201` with its session cookie stripped and the new session orphaned. `Set-Cookie` is now relayed to every caller without a machine credential: a request with no credential at all, or with a session cookie only. It is still stripped when the inbound request carries an API key or an `Authorization: Bearer` token, alone or beside a session cookie, since such a caller authenticates with that key or token and a cookie would only plant session state in whatever jar its HTTP client keeps; a bearer client gets its token through `bearerMode`'s `set-auth-token` header. A request carrying a session cookie and a bearer token, which previously received `Set-Cookie`, no longer does.
- 90e1793: The core's crypto now runs on Cloudflare Workers (#748). Workers apps gain working JWTs and OIDC: ES256, `JwtService`'s default, failed to sign and verify on every compatibility date (workerd's `node:crypto` rejects a `KeyObject` beside `dsaEncoding` with `ERR_INVALID_ARG_TYPE`), which broke `JwtService`, the OIDC provider's `id_token`s, ES256 `id_token` verification in `OAuthService` and `appleClientSecret`; `signJws` and `verifyJws` now pass the PEM or the JWK instead, and sign and verify exactly as before on Node (the same tokens, the same refusals). `generateJwsKeyPair`, and so `JwtService`'s first key, failed from compatibility date 2025-12-03, where workerd's JWK export carries absent members as `undefined`; those are dropped. Apps on a compatibility date before 2024-09-23 also gain the default PBKDF2 and scrypt password hashers, AES-256-GCM (`aes256GcmCipher`, the session cookie cache) and the WebAuthn signature checks, which read the `Buffer` global that `nodejs_compat` sets only from that date and now import it from `node:buffer`. The README's new Runtimes section states the supported floor: `nodejs_compat` and a compatibility date of 2023-01-01 or later, tested inside a real workerd.

## 0.4.0

### Minor Changes

- 2a2252c: The optional peer `@thomasfosterau/effect-jsonapi` moves to `^0.22.0` (was `^0.21.0`), so an application on effect-jsonapi 0.22 no longer gets a peer mismatch (#723). It is still needed only by `./http` (and `./client/testing` through it); `./http` now requires 0.22, so an application on 0.21 upgrades effect-jsonapi with this release. effect-jsonapi 0.22 itself requires `effect ^4.1.0`, the floor effect-auth already declares.
  
  What a consumer of the HTTP API sees:
  
  - A `400` the JSON:API tier answers for a request it could not decode (a malformed query or body, answered by effect-jsonapi's `SchemaErrors` middleware) no longer repeats its `detail` in `meta`: the error object is `{ status: "400", code: "bad_request", title: "Bad Request", detail: "Request query failed validation" }`, without `meta: { detail: … }`. Read `errors[].detail`, which was already there.
  - Every other effect-auth error body is unchanged: the JSON:API errors keep `detail` and `meta: { message, code? }`, and the `406` / `415` content-negotiation errors keep the codes `not_acceptable` / `unsupported_media_type` they already carried.
- 6b7ffa8: **Security hardening (#718):** a record looked up by its id no longer reveals that it exists before the permission check. Before, an unknown id answered differently from another tenant's record, so a caller holding a foreign id could confirm it was real, and a stranger could learn whether an invitation was still pending.
  
  - `PATCH` / `DELETE /organization-members/:id`, `GET /organization-members/:id/teams`, `DELETE /organization-domains/:id`, `POST /organization-domains/:id/verifications`, `PATCH` / `DELETE /organization-roles/:id` and `DELETE /team-members/:id` answer an unknown id with the same `403` and body as another tenant's record and a member without the permission: `Missing permission '<permission>' in this organization` (`member:update`, `member:delete`, `domain:manage`, `role:manage`, `team:manage-members`), or `You are not a member of this organization` for a membership's teams, which any member may read. An unknown id no longer answers `404`. The operator's `DELETE /admin/organization-domains/:id` still answers an unknown id `404`, after the admin check.
  - The team operations (`updateTeam`, `deleteTeam`, `addTeamMember`, `removeTeamMember`, and so `PATCH` / `DELETE /teams/:id` and `POST /teams/:id/members`) refuse an unknown team with the `Missing permission` error a stranger gets, and `listTeamMembers` (`GET /teams/:id/members`) with the `You are not a member` one, instead of `Team not found`.
  - `cancelInvitation` and `resendInvitation` (`PATCH /invitations/:id` to `canceled`, `POST /invitations/:id/deliveries`) check `invitation:cancel` / `invitation:create` first: an unknown id, a stranger and a member without the permission get the same `Missing permission` error and `403`, whatever the invitation's status, instead of `Invitation not found` or `Invitation is no longer pending`. A permitted member still gets `Invitation is no longer pending` for one that is not.
  
  No public signature changes; the `404` and the `not found` messages these routes documented do.

## 0.3.0

### Minor Changes

- 8d7fe03: **Security fix (#678):** an account lock no longer blocks magic-link and one-time-code recovery, the captcha now guards the code and link sends, unknown challenges and tokens count against the per-IP limit, passkey sign-in and `EmailOtpService.check` run the `beforeAuthenticate` gate, and an admin impersonation no longer clears the target's lockout.
  
  - **Lock scope.** `AccountLockoutPlugin` exempts the possession proofs (email OTP, phone OTP, magic link; `isPossessionMethod`) from its account lock: it neither refuses them nor counts them. Before, anyone who knew a handle could lock its owner out of passwordless recovery for `lockoutDurationMs`. Their guesses stay bounded by the per-code `maxAttempts`, the per-address failure backoff (#590), 256-bit magic-link tokens and the rate limits. A session one of them issues clears the lock, as any session the user earns does.
  - **Captcha on sends.** A new hook point, `beforeSendCode` (`SendCodeAttempt`: `{ method, purpose, address, captchaToken? }`), runs at the start of `EmailOtpService.send`, `PhoneOtpService.send` and `MagicLinkService.send`, before the address is looked up. Each send takes `SendCodeOptions` (`{ captchaToken? }`) as a new last argument; `POST /otp-challenges` takes a `captchaToken` attribute on every channel and answers `400` when the captcha refuses; the client's `magicLink.send`, `emailOtp.send` and `phoneOtp.send` take `captchaToken`. `CaptchaPlugin` has a new `"sendCode"` endpoint, which guards that hook.
  - **Unkeyed attempts.** An unknown or expired second-factor challenge (TOTP, backup code, OTP second factor), magic-link token or passkey challenge, and an unknown passkey credential, now fire `beforeAuthenticate` with no `identifier` before failing, so `IPRateLimitPlugin` counts them. The per-account plugins let such an attempt through.
  - **Coverage.** `EmailOtpService.check` (every purpose, method `"email-otp"`) and `WebAuthnService.verifyAuthentication` (new method `"passkey"`, keyed on the credential's user, before the signature is checked) fire `beforeAuthenticate`.
  - **Impersonation.** `AccountLockoutPlugin` leaves the counts standing when `AdminService.impersonateUser` issues a session; a new `isImpersonationSession(session)` names such a session (`attributes.impersonatedBy`).
  
  **Breaking:**
  
  - `CaptchaPlugin`'s default `endpoints` is now `["signUp", "signIn", "sendCode"]`: with the defaults, every code and link send needs a `captchaToken` that verifies. Pass `endpoints: ["signUp", "signIn"]` to keep the sends unguarded.
  - `AuthenticateAttempt.identifier` is optional (absent for an unkeyed attempt), and `authenticationSubject` returns `string | undefined`. A custom `beforeAuthenticate` plugin that reads either must handle the unkeyed case.
  - `AuthenticationMethod` adds `"passkey"`. A plugin that matches on the method exhaustively must handle it.
  - `WebAuthnService.layer` / `make` require `Hooks` (provide `Hooks.Default` for no plugins), and `verifyAuthentication` can fail with a `HookError`.
  - `EmailOtpService.check` and the three sends can fail with a `HookError`, and a hand-written `Hooks` implementation needs `beforeSendCode`.
  - `AccountLockoutPlugin` no longer locks out or counts email OTP, phone OTP and magic-link attempts.
- c80f91c: **Security fix (#592):** username, email OTP, phone OTP, magic-link and second-factor sign-ins now run the lockout, captcha and rate-limit plugins, and account lockout clears only when a session is issued. Before, only email-and-password sign-in fired `beforeSignIn`, the hook those plugins guarded, so `UsernameService.signIn` (and `POST /sessions` with `method: "username"`) could guess a password with no lockout, per-account limit, per-IP limit or captcha; and a correct password that earned only a second-factor challenge reset the lockout counter, so an attacker holding the password could guess TOTP codes without ever being locked out.
  
  A new hook point, `beforeAuthenticate`, runs in every credential-verifying flow (email and password, username, email OTP, phone OTP, magic link, and the TOTP, backup-code and OTP second factors), after the handle is resolved to a user and before the credential is checked or a code, link or challenge is spent. Its input is `AuthenticateAttempt`: `{ method, identifier: { type, value }, userId?, captchaToken? }`. `authenticationSubject(attempt)` gives the per-account key: `user:<id>` for a resolved handle, else `<type>:<value>`. `beforeSignIn` stays, for rewriting an email-and-password sign-in's input.
  
  **Breaking:**
  
  - `AccountLockoutPlugin`, `CaptchaPlugin`, `RateLimitPlugin` and `IPRateLimitPlugin` hook `beforeAuthenticate` instead of `beforeSignIn`. A test or a custom flow that drove them through `hooks.beforeSignIn` must call `hooks.beforeAuthenticate`.
  - `AccountLockoutPlugin` keys its counters on the account (`lockout:user:<id>`, or `lockout:<type>:<value>` for a handle no account holds) instead of the email (`lockout:<email>`), so counts stored under the old keys are ignored and lapse. It clears them in `afterCreateSession` (any session issued for the user) instead of `afterSignIn`, and no longer on a sign-in that returned only a second-factor challenge. A lock now refuses every method of the account, a magic link and a one-time code included. A new per-user second-factor count (`lockout:second-factor:user:<id>`, `maxSecondFactorAttempts`, default 5) runs across challenges and refuses second-factor redemption with `AccountLockedError` while locked.
  - `RateLimitPlugin` keys its bucket on `signin:<subject>` instead of `signin:<email>`, and draws second-factor redemptions from `second-factor:<subject>` under `RateLimitPresets.totpVerification`.
  - `IPRateLimitPlugin`'s `signin` bucket now counts every first-factor method, and second-factor redemptions draw on a new `second-factor` bucket (`secondFactor` option, default `RateLimitPresets.totpVerification`). Without a client address, these flows are refused with `RateLimitError` too.
  - `CaptchaPlugin`'s `"signIn"` endpoint also guards username sign-in, which now needs a token: `UsernameSignInInput.captchaToken`, the `captchaToken` attribute on the `username` sign-in credential and `UsernameSignInPayload`, and `captchaToken` on the client's `signInUsername`.
  - `EmailOtpService`, `PhoneOtpService`, `MagicLinkService`, `MultiFactorService` and `OtpSecondFactorService` now require `Hooks` when their layers are built.
  - The `Hooks` service has a new member, `beforeAuthenticate`: a hand-written `typeof Hooks.Service` implementation must add it.
- fd32f3f: **Security — an organization can no longer self-attest an email domain, and a domain claim no longer reveals or blocks another tenant's (#598).** Any user could create an organization, claim someone else's domain with the `manual` strategy and call `verifyDomain`: holding `domain:manage` was the whole attestation. The claim was then `verified`, so with `jitProvisioning` on, every SSO user at that domain joined the attacker's organization. Because claims were globally unique, the real owner could never claim the domain, and the refusal ("already claimed by another organization") confirmed other tenants' claims.
  
  Now a tenant proves a domain only through DNS, and manual attestation is the application operator's:
  
  - `OrganizationService.addDomain` always makes a `dns` claim with a server-minted token. `AddOrganizationDomainInput` loses `verificationStrategy`, and over HTTP `POST /organizations/:id/domains` answers `400` to `verificationStrategy: "manual"` (`"dns"` is still accepted). The `organization-domains` resource's `createInput` no longer has the attribute.
  - `verifyDomain` runs only the `DomainVerifier` check. It refuses an unverified `manual` claim, and a passed check while another organization holds the domain verified.
  - New `OrganizationService.attestDomain(organizationId, domain)`: a server-side call, with no actor, that the operator makes after checking ownership out of band. It attests the organization's existing claim in place (same id, DNS token dropped) or creates one, `verified` with the `manual` strategy. The platform-admin endpoint is `POST /admin/organization-domains` (the domain as an attribute, the organization as the `organization` relationship), gated on the server's `isAdmin` like SSO connection registration, never on an organization permission: `201` with the claim, `400` on a refusal. The browser client gains `admin.attestDomain({ organizationId, domain })`, typed with the new `Http.AdminAttestDomainPayload`.
  - Claims are unique per organization and domain, not globally. Several organizations may hold pending claims on one domain, each with its own token, and at most one claim per domain is `verified`. `addDomain` consults only the organization's own claims, so it no longer reveals another tenant's claim, and a pending claim cannot squat a domain.
  - **Store contract:** `OrganizationDomainStore.getByDomain` is replaced by `getVerifiedByDomain(domain)`, which answers only the `verified` claim on the domain (or `null`). JIT provisioning reads it.
  
  Migration:
  
  - Replace `getByDomain` in your `OrganizationDomainStore` with `getVerifiedByDomain`, filtering on `verificationState = 'verified'`. Replace a unique index on `domain` with one on `(organization_id, domain)`, plus, where your database has partial indexes, a unique index on `domain` over the verified rows.
  - Drop `verificationStrategy` from `addDomain` calls. A tenant that cannot publish a DNS record asks the operator, who calls `attestDomain` (or `POST /admin/organization-domains`).
- eafa773: **Security — every platform-admin HTTP endpoint now honours a custom `AdminConfig`, and the operator can release and audit domain claims (#680).** The OAuth-client, SSO-provider and domain-attestation endpoints checked only the default admin rule (role `admin`), not the `AdminConfig` given to `AdminService.layer`. A deployment that moved its admins to another role (`adminRoles: ["operator"]`) or to `adminUserIds` locked its real admins out of those endpoints, and left every user with role `admin` able to register OAuth clients and SSO connections and attest domains.
  
  - **Breaking:** the admin gate behind `/oauth-clients`, `POST /sso-providers` and `/admin/organization-domains` now asks the mounted `AdminService`, through its new `isAdmin(user)` method, the same rule `/admin/users` applies. Without an `AdminService` it still falls back to the default `isAdmin` (role `admin`). A role-`admin` user that the configuration does not name is now refused with `403`.
  - New `OrganizationService.releaseDomain(organizationId, domain)`: the operator's server-side release of an organization's claim, whatever its state, to settle a dispute. It answers the released claim, and refuses an unknown organization, an invalid domain or a domain the organization holds no claim on. The platform-admin endpoint is `DELETE /admin/organization-domains/:id` (`204`, `404` for an id that names no claim), gated like the attestation. The browser client gains `admin.releaseDomain(domainId)`.
  - Attestation audit trail: `OrganizationDomain` gains `attestedBy`, the attester `attestDomain(organizationId, domain, { attestedBy })` records (new `AttestDomainOptions`). `POST /admin/organization-domains` passes the admin's user id. On the wire it is the `organization-domains` resource's `attester` relationship (to `users`, `null` when nobody is recorded), and `Http.OrganizationDomainView` gains `attestedBy`. `verifiedAt` is the attestation time. A repeated attestation leaves the claim, and its attester, unchanged.
- 701eebc: Security hardening (#661): an empty entity id names no entity, so it never matches. Before, `Entity.ref("User", "")` was an ordinary principal. An owner permit (`resource.owner == principal`) granted it every row whose owner was `""`, in `Policy.decidePure` and in `ReadScope.compile` alike, so an integrator that used the empty id as a "no user" stand-in granted those rows to signed-out callers.
  
  - **Decoding:** `Entity.EntityRef`'s `id` is now `Schema.NonEmptyString` (breaking). A stored policy, a request or a logged slice that names `""` fails to decode.
  - **Decisions:** `Policy.decidePure` and `Policy.decide` deny a request whose principal, action or resource has an empty id before any policy runs, custom predicates included. `Policy.Decision["reason"]` gains `"invalid-request"` (breaking for exhaustive matches), and `Policy.enforce` and the HTTP `Forbidden` carry it. `Policy.isWellFormed(request)` is the check.
  - **Read scopes:** `ReadScope.compile` returns `ReadScope.deny` for an empty-id principal or action. An empty-id entity value never compiles to an `Eq` atom, so a scope never admits an empty owner column for it.
  - **Equality:** `Entity.refEquals`, `Entity.attributeValueEquals` and `Entity.entityIn` are `false` whenever a side has an empty id, at any depth and even against itself. `Entity.namesEntity(ref)` is the new predicate. `Entity.ref` stays total.
  - **Guards:** `Guard.make` reads a viewer whose `id` is empty as anonymous. `OwnedAccess` and `ReferenceAccess` follow, so `canView` admits only public rows and `readScope` is `public`.
  
  Migration: don't use an empty id for a signed-out caller. Give it a principal of its own type, such as `Anonymous::"anonymous"`, which user-typed policies never match. Handle `"invalid-request"` wherever you switch on `Decision.reason`.
- fe036f1: Security hardening (#666): an empty entity type names no entity, so it never matches, as an empty id already does (#661). Before, `Entity.ref("", "u1")` was an ordinary reference: it decoded, it equalled itself, a permit scoped to `Policy.isType("")` matched it, and an owner permit over an attribute bound to the type `""` compiled to an owner filter.
  
  - **Decoding:** `Entity.EntityRef`'s `type` is now `Schema.NonEmptyString` (breaking). A stored policy, a request or a logged slice that names an entity of type `""` fails to decode.
  - **Decisions:** `Policy.decidePure` and `Policy.decide` deny a request whose principal, action or resource has an empty type with reason `"invalid-request"`, before any policy runs, custom predicates included. `Policy.isWellFormed` checks the type as well as the id.
  - **Read scopes:** `ReadScope.compile` returns `ReadScope.deny` for an empty-type principal or action, and an empty-type entity value never compiles to an `Eq` atom.
  - **Equality:** `Entity.namesEntity` checks both fields, so `Entity.refEquals`, `Entity.attributeValueEquals` and `Entity.entityIn` are `false` whenever a side has an empty type, at any depth and even against itself. No type scope matches an empty type, `Policy.isType("")` included. `Entity.ref` stays total.
  
  Migration: don't use an empty type for any entity. A signed-out caller is a principal of its own type, such as `Anonymous::"anonymous"`.
- de98263: **Security fix (#694):** the first proof of an email address now removes every credential the account held, not only its password and sessions. Before, someone who signed up with an address they did not own and then linked an OAuth provider that reports emails unverified, registered a passkey, minted an API key or enrolled a second factor kept that access after the address's real holder proved it.
  
  When a flow promotes an unverified email identifier to verified on a proof (the verification link, a magic link, an email OTP, an invitation token, or a provider-verified email through OAuth, Google One Tap or SSO), the account's linked OAuth accounts (`OAuthAccountStore`), passkeys (`CredentialStore`), API keys (`ApiKeyStore`), multi-factor enrolment (`MultiFactorStore`: the TOTP secret and backup codes) and trusted devices (`TrustedDeviceStore`) are deleted before its sessions are revoked. Each store is optional: a store the layer's context does not provide is skipped. The holder enrols their own credentials afterwards. In the OAuth sign-in, the provider link being made is created after the sweep and survives it. An address that is already verified keeps everything, as before.
  
  `AuthLifecycleService.verifyEmail` now goes through the same first-proof path as the other flows. `OAuthAccount` and `OAuthAccountStore` moved to their own module; `@thomasfosterau/effect-auth/oauth` and the root `Auth.OAuth` namespace export them as before.
- 3829977: **Security fix (#704):** the first proof of an email address now also removes the phone numbers and OIDC-provider tokens the account's earlier, unproven holder could still use. Before, someone who signed up with an address they did not own kept two ways back in after its real holder proved it: a phone number they had added, which signs in with a phone one-time code, and the access and refresh tokens the core's OIDC provider had issued them (a refresh token mints new access tokens).
  
  `proveAddress` now deletes the account's unverified phone identifiers (through `IdentifierStore.listByUser` and `delete`) and, when the layer's context provides an `OidcTokenStore`, every access and refresh token issued to the user, before its sessions are revoked as before. A phone number the account already verified stays: its holder proved it. JWTs already issued (`Jwt`) cannot be revoked and expire on their own. An address that is already verified keeps everything, as before.
  
  `OidcTokenStore` gains a required `deleteByUserId(userId)`, which deletes every token issued to the user for every client; a custom `OidcTokenStore` must implement it. `Testing.memoryOidcTokenStore` implements it.
- 4037bcf: Security fix (#586): an organization invitation can no longer be accepted with an unverified email identifier on the invitation id alone. An attacker could sign up with an invitee's address (unverified, with a session by default) and accept the invitation, joining at the invited role, owner or admin included. Now each invitation carries a secret 256-bit token, stored only as its SHA-256 digest (`Invitation.tokenHash`) and handed to `sendInvitationEmail` for the link; presenting the token is the proof of the address. `acceptInvitation(userId, { invitationId, token, currentSessionId? })` and `rejectInvitation(userId, { invitationId, token })` take it, and a wrong or missing token answers "Invitation not found". Acceptance still works for apps that run without email verification: when the matching email identifier is unverified, the token is its first proof and goes through the same path as a magic link or an email OTP (#440), clearing the account's password and revoking every session but `currentSessionId` before the identifier is marked verified. `resendInvitation` mints a new token, so the link sent earlier stops working.
  
  Breaking: `sendInvitationEmail` now receives `{ invitation, organization, token }` (`InvitationDelivery`) and is required to invite or resend (without it `inviteMember` refuses). `OrganizationService.layer` now also requires `EmailPasswordStore` and `SessionService`. Store implementations persist the new `tokenHash` field. Over HTTP, `PATCH /invitations/:id` to `accepted` or `rejected` takes the token as the input-only `token` attribute (`400` without it or with a wrong one); the client's `organization.acceptInvitation(invitationId, token)` and `rejectInvitation(invitationId, token)` take it as a second argument, and `./client/testing`'s `makeServerFixture` exposes the delivered tokens as `sentInvitations`.
- 9598882: Attribute, metadata and claims bags are typed as JSON (#443). The core exports `Json` and `JsonObject` (Effect's `Schema.Json` / `Schema.JsonObject`, as types and as schemas), and `Attributes` is now `JsonObject` (was `Record<string, unknown>`). The same type replaces `Record<string, unknown>` for user and session `attributes` and every `sessionAttributes` option, API-key, organization, OIDC-client and one-time-token `metadata`, JWT claims (`definePayload`, `sign`'s extra claims, `verify`, `RemoteJwksVerifier.verify`) and JWKs (`JwtKeyPair.publicKeyJwk`, `Jwks.keys`), Google One Tap `claims`, `OAuthUserInfo`'s extra fields and `mapProfile`'s input, the OIDC provider's `userinfo` and metadata documents, and `Messages` params; the HTTP tier's `Attributes`, `ClaimsView` and `JwksView` schemas validate JSON. In effect-auth-drizzle, the attribute columns are `$type<Auth.JsonObject>()` and `defineSchema`'s `attributes` mappings expect that type. The stores already persisted these bags as JSON, so nothing changes at runtime for JSON values.
  
  Migration: a value in one of these bags must be JSON: a string, a number, a boolean, `null`, or arrays and objects of those. Convert anything else before it goes in: a `Date` to an ISO string or epoch milliseconds, a class instance to a plain object, and leave a key out instead of setting it to `undefined`; functions, `Map`s, `Set`s and `bigint`s have no JSON form. A value read out of a bag is now `Json` rather than `unknown`, so narrow it (`Predicate.isString`, …) before use. An `interface` is not assignable to `JsonObject` (it has no index signature); declare the bag's shape with a `type` alias instead. A drizzle table your app defines writes `jsonb().$type<Auth.JsonObject>()` (or `json()` / `text({ mode: "json" })`) for its attribute bag. `./testing`'s `viewerLayerAs` default `toUser` now copies only the viewer's JSON-valued fields into `attributes`.
- dd8715a: **Breaking (HTTP, client):** admin, impersonation, API keys, OIDC-provider clients, SSO registration and sign-in, JWT issuance and device approval are JSON:API resources (#205, slice 5). The endpoints take `application/vnd.api+json` documents and answer JSON:API documents and error documents.
  
  | Before                                                         | Now                                                                                                                                                                                       |
  | -------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
  | `POST /admin/users/list`                                       | `GET /admin/users?filter[email]=…&page[offset]=…&page[limit]=…`: `users` resources, `meta.total`                                                                                          |
  | `POST /admin/users/set-role`                                   | `PATCH /admin/users/:id` with `role`                                                                                                                                                      |
  | `POST /admin/users/remove` · `/admin/users/revoke-sessions`    | `DELETE /admin/users/:id` · `DELETE /admin/users/:id/sessions`: `204`                                                                                                                     |
  | `POST /admin/users/ban` · `/admin/users/unban`                 | `POST /user-bans`, the user as the `user` relationship (`201`: the ban, its id the user's, the user included) · `DELETE /user-bans/:id` (`204`)                                           |
  | `POST /admin/impersonate` · `/admin/stop-impersonating`        | `POST /impersonations`, the user as the `user` relationship (`201`, the session cookie swapped) · `DELETE /impersonations/current` (`204`)                                                |
  | `GET` · `POST /api-keys` · `PATCH` · `DELETE /api-keys/:keyId` | The same paths as JSON:API: `api-keys` resources; the create answers `201` with the plaintext key in `meta.key`                                                                           |
  | `GET /oauth2/clients` · `POST /oauth2/register`                | `GET` · `POST /oauth-clients` (`201`, a confidential client's secret in `meta.clientSecret`); the client's `type` is the `clientType` attribute                                           |
  | `PATCH` · `DELETE /oauth2/clients/:clientId`                   | `PATCH` · `DELETE /oauth-clients/:id`                                                                                                                                                     |
  | `POST /sso/register`                                           | `POST /sso-providers` (`201`): an `sso-providers` resource; the request takes `relationships.organization` (no `organizationId` attribute), and the answer carries it the same way (#642) |
  | `POST /sign-in/sso`                                            | `POST /sso-authorizations` (`201`): the IdP `url`, the round-trip state as the id                                                                                                         |
  | `GET /token`                                                   | `POST /tokens` (`201`): `token` and `expiresAt`, the id the token's SHA-256 digest                                                                                                        |
  | `POST /device/approve` · `/device/deny`                        | `POST /device-authorizations/decisions` with `userCode` and `decision` (`approved`, which needs the session, or `denied`): `204`; the code stays in the body                              |
  
  - **Left as they are**, because their wire format is fixed by a specification: RFC 8628's `POST /device/code` and `/device/token`, the SSO callbacks (`POST /sso/callback`, `POST /sso/saml/acs/:providerId`, `GET /sso/saml/metadata/:providerId`), the JWKS (`/jwks`, `/.well-known/jwks.json`), and the OIDC provider's `/oauth2/authorize`, `/oauth2/consent`, `/oauth2/token`, `/oauth2/userinfo`, RFC 7591 / 7592 `/register` and RFC 8414 discovery.
  - **Discovery:** the OIDC provider's `/.well-known/openid-configuration` and `/.well-known/oauth-authorization-server` advertise `registration_endpoint` only while dynamic registration is enabled. They used to name the admin-gated `/oauth2/register`, which was never an RFC 7591 endpoint and is gone.
  - **CSRF:** minting a JWT is now a `POST`, so the trusted-origin check covers it like every other write; the special case that treated `GET /token` as state-changing is removed.
  - **`DELETE /impersonations/current` answers `404` on a session that is not an impersonation**; `POST /admin/stop-impersonating` signed any session out. Ending an impersonation also drops the session from a multi-session device list, as `DELETE /sessions/current` does.
  - Permissions and refusal statuses are unchanged: admin calls need `isAdmin` (`403`), an unknown user answers `400`, a key the caller does not own `400`, an unknown or statically configured OAuth client `400`. No store contract changes: every resource is addressed by an id the stores already keep.
  - `./client`: the methods keep their arguments and results and call the new endpoints, except `admin.unbanUser`, which now resolves with nothing (the lifted ban answers `204`, not the user).
  - Every old endpoint, store-contract, client and status-code change of the conversion is in [the migration guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/jsonapi-migration.md).
- 325f231: **Breaking (HTTP, store contract, client):** organizations, members, invitations and device sessions are JSON:API resources (#205, slice 4a). The endpoints take `application/vnd.api+json` documents and answer JSON:API documents and error documents.
  
  | Before                                                                          | Now                                                                                                                                   |
  | ------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
  | `GET /multi-session/list`                                                       | `GET /device-sessions`: `device-sessions` resources (`active` marks the current one), their users in `included`                       |
  | `POST /multi-session/set-active`                                                | `PATCH /device-sessions/active` with a `device-sessions` linkage: `204`                                                               |
  | `POST /multi-session/revoke`                                                    | `DELETE /device-sessions/:id`: `204`                                                                                                  |
  | `GET /organizations` · `POST /organization/create`                              | `GET /organizations` · `POST /organizations` (`201`)                                                                                  |
  | `GET` · `PATCH` · `DELETE /organization/:organizationId`                        | `GET` · `PATCH` · `DELETE /organizations/:id`; `GET` answers the organization alone, its members are `GET /organizations/:id/members` |
  | `PUT /organization/:organizationId/default-role`                                | `PATCH /organizations/:id` with `defaultRole`                                                                                         |
  | `POST /organization/set-active`                                                 | `PATCH /organizations/active` with an `organizations` linkage, or `data: null` to clear it: `204`                                     |
  | `POST /organization/:organizationId/members`                                    | `POST /organizations/:id/members`, the user as the `user` relationship: `201`                                                         |
  | `PATCH /organization/:organizationId/members` (by `userId`)                     | `PATCH /organization-members/:id` with `role`                                                                                         |
  | `POST /organization/:organizationId/members/:userId/deactivate` · `/reactivate` | `PATCH /organization-members/:id` with `status: "inactive"` · `"active"`                                                              |
  | `DELETE /organization/:organizationId/members/:userId`                          | `DELETE /organization-members/:id`: `204`                                                                                             |
  | `GET` · `POST /organization/:organizationId/invitations`                        | `GET` · `POST /organizations/:id/invitations` (`201`)                                                                                 |
  | `POST /invitations/:invitationId/accept` · `/reject` · `/cancel`                | `PATCH /invitations/:id` with `status` `accepted` (the new membership in `meta.membership`) · `rejected` · `canceled`                 |
  | `POST /invitations/:invitationId/resend`                                        | `POST /invitations/:id/deliveries`: `202` with the invitation                                                                         |
  
  - **Store contract:** `OrganizationStore` gains `getMemberById(memberId)`, answering the membership with that `Member.id` (in any organization) or `null`. A membership is now addressed by its stored id, so every `OrganizationStore` implementation must add it; `Testing.organizationStoreConformance()` (`@thomasfosterau/effect-auth/testing`) checks it with the rest of the membership contract. `OrganizationService` gains `getMemberById` as well.
  - **Device sessions are named by their stored id** (the hash of the session token), never the token: the old `/multi-session/*` list answered, and its actions took, the raw tokens the device's cookies hold. A device-session id is safe in a URL.
  - `PATCH /organizations/:id` now applies `jitProvisioning` (the old endpoint accepted and dropped it).
  - `Http.UpdateMemberRolePayload` is `{ role }` (no `userId`).
  - `./client`: `organization.updateMemberRole(memberId, { role })`, `removeMember(memberId)`, `deactivateMember(memberId)` and `reactivateMember(memberId)` take the membership's own `id` (from `get(…).members` or `addMember`) instead of `(organizationId, userId)`. `multiSession.setActive` / `revoke` take the `session.id` that `multiSession.list()` answers, now the stored id. The other organization and multi-session methods keep their arguments and results and call the new endpoints.
  - Every old endpoint, store-contract, client and status-code change of the conversion is in [the migration guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/jsonapi-migration.md).
- 4649a7b: **Breaking (HTTP, store contract, client):** organization domains, custom roles, teams and team members are JSON:API resources (#205, slice 4b). The endpoints take `application/vnd.api+json` documents and answer JSON:API documents and error documents; nothing is left on the old `/organization/*` routes.
  
  | Before                                                              | Now                                                                                                                                            |
  | ------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
  | `GET` · `POST /organization/:organizationId/domains`                | `GET` · `POST /organizations/:id/domains` (`201`): `organization-domains` resources                                                            |
  | `DELETE /organization/:organizationId/domains/:domainId`            | `DELETE /organization-domains/:id`: `204`                                                                                                      |
  | `POST /organization/:organizationId/domains/:domainId/verify`       | `POST /organization-domains/:id/verifications`: `200` with the claim                                                                           |
  | `GET /organization/:organizationId/roles`                           | `GET /organizations/:id/roles`: `organization-roles` resources                                                                                 |
  | `PUT /organization/:organizationId/roles/:role` (create or replace) | `POST /organizations/:id/roles` with `role` and `permissions` (`201`; `409` when defined) · `PATCH /organization-roles/:id` with `permissions` |
  | `DELETE /organization/:organizationId/roles/:role`                  | `DELETE /organization-roles/:id`: `204`                                                                                                        |
  | `GET` · `POST /organization/:organizationId/teams`                  | `GET` · `POST /organizations/:id/teams` (`201`): `teams` resources                                                                             |
  | `PATCH` · `DELETE /teams/:teamId`                                   | `PATCH` · `DELETE /teams/:id`                                                                                                                  |
  | `GET` · `POST /teams/:teamId/members`                               | `GET` · `POST /teams/:id/members`, the user as the `user` relationship (`201`): `team-members` resources                                       |
  | `DELETE /teams/:teamId/members/:userId`                             | `DELETE /team-members/:id`: `204`                                                                                                              |
  | `GET /organization/:organizationId/members/:userId/teams`           | `GET /organization-members/:id/teams`                                                                                                          |
  
  - **Store contract:** `TeamMember` and `OrgRole` gain an `id`. `OrganizationStore.addTeamMember` takes the whole `TeamMember` (its id minted by the caller) instead of `(teamId, userId)`, and the store gains `getTeamMemberById(teamMemberId)` and `getOrgRoleById(orgRoleId)`, each answering the record with that id or `null`. `upsertOrgRole` is still keyed by `(organizationId, role)`; the service passes the stored id when it replaces a definition, so a definition keeps its id. Every `OrganizationStore` implementation must add the two lookups, store the ids, and take the new `addTeamMember`; `Testing.organizationStoreConformance()` now checks team memberships and role definitions by id alongside memberships. `OrganizationService` gains `getTeamMemberById`, `getOrgRoleById` and `getDomainById` (no permission check; the operation applied to the record decides).
  - Permissions are unchanged: listing domains, roles, teams and team members needs membership, and a refusal (or a server with no `OrganizationDomainStore`) still answers `403`. An unknown domain claim, role definition, membership or team membership id now answers `404`; an unknown team id still answers `403`.
  - `Http.TeamMemberView` and `Http.OrgRoleView` gain `id`; `Http.CreateOrgRolePayload` (`{ role, permissions }`) is new.
  - `./client`: `organization.removeDomain(domainId)` and `verifyDomain(domainId)` take the claim's `id` alone; `upsertRole` is replaced by `createRole(organizationId, { role, permissions })` and `updateRole(roleId, { permissions })`, and `deleteRole(roleId)` takes the definition's `id`; `listTeamsForMember(memberId)` takes the membership's `id`; `removeTeamMember(teamMemberId)` takes the team membership's `id` (from `addTeamMember` or `listTeamMembers`). The other domain, role and team methods keep their arguments and results and call the new endpoints.
  - Every old endpoint, store-contract, client and status-code change of the conversion is in [the migration guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/jsonapi-migration.md).
- d66403e: Purge spent rate-limit entries from the `KeyValueStore` backend (#709). `purgeExpiredKV` now also deletes the `RateLimitStoreKV` entries (and so `layerKV`'s and `Testing.memoryStores`') whose window and block have both passed, and `PurgeExpiredKVResult` gains `rateLimits`, the count it deleted. An entry inside its window or still blocked stays. `KeyValueStore` has no per-entry TTL, so the purge, scheduled by the host, is what keeps these entries bounded.
- cf1e3c9: List the signed-in user's own pending invitations (#706). `OrganizationService.listInvitationsForUser(userId)` answers the pending, unexpired invitations addressed to the user's verified email identifiers (the ones they may accept or reject by id without the emailed token, #673); an unverified address contributes none. The HTTP tier serves it as `GET /invitations`, the top-level `invitations` collection scoped to the caller (`401` without a session), whose resources never carry the token or its digest, and the browser client as `client.organization.listMyInvitations()`.
- 7a651a3: Security fix (#602): identifier lookups no longer resolve a different account when the database compares strings loosely.
  
  On MySQL the identifiers table's `value` column used the server's default collation (`utf8mb4_0900_ai_ci` on MySQL 8), which is case-, accent- and width-insensitive. A password reset or magic link requested for a look-alike address such as `bob@exämple.com` (an IDN domain an attacker holds) found `bob@example.com`'s identifier, so the reset token for Bob's account was mailed to the attacker's address. PostgreSQL and SQLite compare bytes and were not affected.
  
  **effect-auth-drizzle (schema change).** `MySql.tables.identifiers.value` is now `VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin`, in the drizzle table and in `MySql.migrationStatements` / `migrationSql`, so the lookup and the `(type, value)` unique key compare byte for byte. New exports: `MySql.binaryVarchar(name, { length })`, a `varchar` column under that collation for your own identifier columns; and `MySql.identifierCollation` (`"utf8mb4_bin"`). An application's own column the stores look identifiers up in, such as the single-table store's `users.email` or a `defineSchema` value column, needs the same collation on MySQL.
  
  **effect-auth (core).** Every service now reads identifiers through the new `lookupIdentifier(store, type, value)`, which treats a record whose `type` or `value` differs from the one asked for as a miss and logs a warning. This covers every store, bring-your-own ones included, and a store that compares loosely: a look-alike reads as an unknown address. `resolveUserByIdentifier`, `claimIdentifier` and `replaceIdentifier` use it too, as does the new `findIdentifierOwner(store, getUser, type, value, onDangling)`, which the sign-in-or-create flows (magic link, email and phone OTP, SSO, Google One Tap) now share. A password reset is bound to, stored with and sent to the resolved identifier's own value, and the email-verification resends go to the identifier's value. Behaviour change for a store that compares loosely: a sign-up of a look-alike value now fails on the store's unique index (`AuthError`) instead of reporting `IdentifierTakenError`. `identifierStoreConformance` (`/testing`) gains a case that checks values differing only by case, accent or width are distinct identifiers.
  
  Whether email input is restricted or punycoded is not decided here.
- 1e7d8f4: **Security fix (#581), breaking:** the raw session token no longer reaches a response body, so `HttpOnly` protects it again. Before, the `id` of the `sessions` resource that `POST /sessions`, `POST /users`, `POST /second-factor-challenges/verifications`, `POST /email-verifications/redemptions` and `GET /sessions/current` answered was the session cookie's value, and `Authorization: Bearer <that id>` was accepted, so any script on the origin could read and replay the session. Every session resource is now named by its stored id, the SHA-256 digest of the token, which is not a credential; the one session has one id across `GET /sessions`, `GET /sessions/:id`, `DELETE /sessions/:id`, `device-sessions` and `impersonations`. The token reaches a client only in the `HttpOnly` session cookie and, in the existing opt-in bearer mode (`cookie.bearerMode`), the `set-auth-token` header.
  
  - **`SessionService.createSession` returns `{ session, token }`** (`Types.IssuedSession`, new), and `Session.id` is always the stored id: `validateSession` and `setSessionAttributes` answer the session under its digest. Every sign-in result carries `token` beside `session` (`AuthResult`, `AuthLifecycleResult`, `MagicLinkResult`, `EmailOtpAuthResult`, `PhoneOtpAuthResult`, `OAuthSignInResult`, `SsoSignInResult`, `GoogleOneTapSignInResult`, `AnonymousResult`, `DevicePollResult`, `MultiFactorVerifyResult`, `OtpSecondFactorVerifyResult`, `redeemOneTimeTokenForSession`); `AdminService.impersonateUser` returns `{ session, token }`. Set the cookie from `token`, not `session.id`.
  - **`revokeOtherSessions(userId, keepSessionId)` and `setSessionAttributes(storedSessionId, …)` take the stored id** (`session.id` as the services answer it), as `revokeSessionById` already did; `EmailPasswordService.changePassword`'s `currentSessionId` is that id too. `validateSession` and `invalidateSession` still take the raw token.
  - **`afterSignOut` observes the stored id**, not the token, so `AuditPlugin`'s `auth.signOut` log no longer records a credential. `afterCreateSession` and `afterValidateSession` see sessions under their stored id.
  - `CurrentSession` and the signed session-data cache cookie hold the digest; a cache cookie issued before this release no longer matches and falls back to one store read.
  - `./client`: `getSession()`, `listSessions()` and the cross-tab `BroadcastChannel` message carry the stored id, which `revokeSession` takes (revoking the current session's id now signs it out). `Http.RemoteSession.read` resolves the session under its stored id.
  - `@thomasfosterau/effect-auth-sveltekit`: with this core, `event.locals.auth.session` carries no credential, so a `load` that returns it no longer serializes the token into the page. No API change.
- 8b65156: **Security — OAuth sign-in proves an unverified address on the provider's verification, as Google One Tap and SSO do (#671).** One policy now holds for every IdP-backed sign-in: the first-proof rule (#440). When a first `OAuthService.signInWithCallback` sign-in's provider-verified email matches an existing user whose email identifier is still unverified, the provider's verification is the address's first proof. The flow runs `proveAddress`: it clears the account's password, revokes all of its sessions and marks the address verified, and only then links the provider identity and mints the signed-in user's session. A squatter who signed up with someone else's address and a password keeps nothing, and the address's real holder gets in without proving the address another way first.
  
  A verified local address still links only under the #588 rules: the provider reports `email_verified: true`, and `autoLinkByVerifiedEmail` (default `true`) or a `trustedProviders` entry applies. Without auto-linking for the provider the match fails with `EmailInUseError` and changes nothing, whether the local address is verified or not. An unverified provider email never links and never takes over an address.
  
  **Breaking:**
  
  - `signInWithCallback` no longer refuses a provider-verified match on an unverified local address with `EmailInUseError` (the #588 behaviour); it takes the address over, clearing the earlier sign-up's password and sessions.
  - `OAuthService.layer` and `OAuth.make` now require `EmailPasswordStore` (for `clearPasswordHash`). `Testing.memoryStores`, `@thomasfosterau/effect-auth/sql`'s `layer` and the other storage adapters provide it; an application that composes its stores by hand adds one.
  
  ADR-0007's amendment gains a #671 note.
- 2096e2a: **Security — OAuth sign-in no longer auto-links to an account whose email is unverified (#588).** `OAuthService.signInWithCallback` linked a new provider identity to the user holding its email whenever the provider reported the email verified, without checking whether the local address was verified. A squatter who signed up with someone else's address and a password (email verification is off by default) got the victim's provider account linked to theirs on the victim's first OAuth sign-in, with the squatter's password and sessions still valid. With `trustedProviders`, the link happened even when the provider reported `email_verified: false`.
  
  Now a first OAuth sign-in whose email matches an existing user is linked only when the provider reports `email_verified: true`, the local email identifier is verified, and auto-linking applies to the provider. `autoLinkByVerifiedEmail` still defaults to `true`. Every other match fails with `EmailInUseError` (a conflict) and changes nothing: no account is linked, no session is minted and the existing account keeps its password and sessions.
  
  **Breaking:**
  
  - `trustedProviders` no longer waives the provider's `email_verified` claim. It now means "auto-link this provider even with `autoLinkByVerifiedEmail: false`", under the same verified-match rule.
  - `signInWithCallback` refuses a claimed email with `EmailInUseError` (its error channel gains it) instead of `AuthError`, including when the user store reports the address taken while the user is being created. Code that caught the `AuthError` for this case catches `EmailInUseError`.
  - The real holder of an address someone signed up with unverified cannot use OAuth sign-in until that account is removed or the address is proven another way: the verification link, a magic link or an email OTP, which clear the earlier sign-up's password and sessions.
  
  ADR-0007 is amended to describe this behaviour.
- efba66d: **Security fix (#715):** an organization's invitation list is readable only by a member whose role carries `invitation:create`, the permission that issues invitations. Before, any signed-in user who knew an organization id could list every invitation it had sent (invitee emails, roles and inviters) through `GET /organizations/:id/invitations`.
  
  - `GET /organizations/:id/invitations` answers `403` to a non-member, to a member without `invitation:create` and to an unknown organization id alike, with the same body, so the answer reveals no ids. The browser client's `organization.listInvitations(organizationId)` is unchanged.
  
  **Breaking:**
  
  - `OrganizationService.listInvitations(organizationId)` is now `listInvitations(actorId, organizationId)` and can fail with an `OrganizationError`.
  - `OrganizationService.acceptInvitation` answers `AcceptedInvitation` (`{ member, invitation }`: the new membership and the invitation as accepted) instead of the bare `Member`, since the invitee can no longer read the invitation through `listInvitations`. Read `.member` where you read the result before.
- 7d9579e: **Security fix (#717):** an organization and its member list are readable only by an active member. Before, any signed-in user who knew an organization id could read the organization and every membership in it (user ids, roles, statuses) through `GET /organizations/:id` and `GET /organizations/:id/members`, and the `404` an unknown id got confirmed which ids exist.
  
  - `GET /organizations/:id` and `GET /organizations/:id/members` answer `403` to a non-member, to a deactivated member and to an unknown organization id alike, with the same body, as `GET /organizations/:id/teams`, `/domains` and `/roles` already did. An unknown id no longer answers `404`. The browser client's `organization.get(organizationId)` is unchanged and rejects with that `403`.
  
  - `OrganizationService.listOrganizations(userId)` (and so `GET /organizations`) lists only the organizations the user is an _active_ member of: a deactivated membership no longer shows its organization, since its holder can no longer read it.
  
  **Security fix (#576):** `PATCH /organizations/active` records only an organization the caller is an active member of. Before, any signed-in user could write any id, another tenant's or one that does not exist, into their session's `activeOrganizationId`, which a host that reads the attribute back as the working organization would trust. A non-member, a deactivated member and an unknown id now get the same `403` and body; `data: null` still clears it without a check.
  
  - New: `OrganizationService.requireMembership(userId, organizationId)` fails with an `OrganizationError` unless the user is an active member, alike for a non-member and an organization that does not exist.
  
  **Breaking:**
  
  - `OrganizationService.getFullOrganization(organizationId)` is now `getFullOrganization(actorId, organizationId)`. It requires the actor's active membership and fails with an `OrganizationError` for a non-member and for an organization that does not exist alike.
- 4037bcf: Security fix (#585): organization members can no longer grant beyond their own permissions. An admin could make themselves (or anyone) owner through `updateMemberRole`, `addMember` or `inviteMember`, then demote or remove the original owners, and could bring back a deactivated owner with `reactivateMember`. Now an actor assigns a role (`addMember`, including the organization's `defaultRole` when no role is named, `inviteMember`, `updateMemberRole`) only when their own role carries every permission that role carries, and changes, deactivates, reactivates or removes a member only when it carries every permission of that member's role (the `previousRole` for a reactivation). This covers the owner role and custom roles alike; a wildcard grant (`team:*`) is satisfied only by a wildcard at least as wide (`team:*` or `*:*`). A role name that neither an `OrgRole` nor `config.roles` defines is now rejected by `addMember`, `inviteMember` and `updateMemberRole` (`setDefaultRole` already rejected one). Over HTTP, each refusal answers `403`.
  
  Migration: a role that carries application permissions (`posts:write`, …) can now be granted only by a member whose role carries them too. With the default roles the owner carries only the organization permissions, so if your custom roles carry application permissions, add them (or `"*:*"`) to the owner role in `OrganizationService.layer({ roles })`. Define a custom role (`upsertOrgRole`) before you assign it.
- e2ff7f7: Organization role management follows the grant rule, and invitations can be answered in-app (#673).
  
  - **The default `owner` role is `"*:*"`** (`defaultOrganizationRoles.owner`), so an owner can grant, define and delete any custom role, application permissions (`posts:write`) and wildcards (`team:*`) included. It stays protected from redefinition. An app that passes its own `roles` map keeps its owner entry as written.
  - **`upsertOrgRole` and `deleteOrgRole` follow #585's grant rule.** Defining or redefining a role needs the actor's role to carry every permission in the new definition and every permission the name resolves to now (its custom definition, else its static `config.roles` entry); deleting one needs every permission the definition held and every permission of the static entry it falls back to. An actor can no longer redefine or delete their own role, so a custom role holding `role:manage` cannot widen itself. Over HTTP each refusal answers `403`, as the other role-management refusals do.
  - **A verified address answers an invitation by id.** `InvitationResponseInput.token` (and so `acceptInvitation` / `rejectInvitation`'s input) is now optional: a signed-in user whose matching email identifier is verified may accept or reject without the emailed token, so a dashboard "pending invitations" list works. An unverified match is refused without the token and still accepts with it, the token being the address's first proof (#586); a user the invitation is not addressed to gets "Invitation not found". `PATCH /invitations/:id` no longer answers `400` for a missing `token` attribute, and the browser client's `organization.acceptInvitation(id, token?)` / `rejectInvitation(id, token?)` take the token optionally.
- 6d33e11: Security fix (#590): email and phone OTP sign-in could be brute-forced, because each resend issued a fresh code with a fresh attempt counter, so `maxAttempts` bounded one code and nothing bounded an address. Every wrong code is now also counted against the (address, purpose) pair in a failure budget that a resend, an expiry or the attempt limit never resets, and `send` backs off once it grows: after `backoff.freeFailures` wrong codes (default 5), `send` fails with `ResendTooSoonError` until `backoff.baseDelay` (default one minute), doubled for each further wrong code and capped at `backoff.maxDelay` (default one day), has passed since the latest one. A successful verification resets the count. There is no lockout: once the delay has passed a send goes through, so an attacker can slow an address's owner down but not lock them out. Under the defaults an attacker gets 18 guesses at an address in the first day and 3 a day after that, where before there was no limit. The backoff applies alike to an address with and without an account. `resendCooldown` now defaults to 60 seconds for `EmailOtpConfig` and `PhoneOtpConfig` (was off; `0` turns it off). Codes stay 6 digits.
  
  Breaking: `EmailOtpStore` and `PhoneOtpStore` gain `getFailures`, `recordFailure(address, purpose, at)` and `clearFailures`, over the new `OtpFailures` type (`{ count, lastFailureAt }`; the three methods are `OtpFailureBudget<Purpose>`), with `OtpBackoffConfig` for the new `backoff` option. A store keeps the budget apart from the code's record, so `upsert`, `delete` and `purgeExpired` leave it, and should make `recordFailure` one atomic statement. `EmailOtpStoreKV` keeps it under `email-otp-failures:<purpose>:<email>`, and `./sql` in the new `auth_email_otp_failures` table, which `migrate` (and so effect-auth-alchemy-cloudflare's `AuthSchema` on the next deploy) creates. `./testing` adds `emailOtpStoreConformance` and `phoneOtpStoreConformance`, `memoryPhoneOtpStore` and `memoryOtpFailures` (the budget's three methods, to spread into a store of your own). Migration: implement the three methods on a custom store and run the new conformance suite against it; run `migrate` once on a SQL database; a caller that sent twice in a row on purpose passes `resendCooldown: 0`.
- b386606: `OwnedAccess` gains the axes a content kernel needs to delegate its read rules (#637), and a new `ReferenceAccess` module decides ownerless reference rows.
  
  - **Moderation:** `OwnedRow.unapproved?: boolean | undefined`, read exactly as `draft: true`. The `owned:public`, `owned:follower` and new `owned:group` permits require it to be `false`; the owner and view-private permits ignore it.
  - **No owner:** `OwnedRow.ownerId` is now `string | undefined` (breaking). `undefined` means the row has no owner: no viewer matches the owner arm, and the decision slice carries no `owner` attribute, never an empty or sentinel id. `IsFollower` is never asked about it.
  - **Groups:** `Visibility` gains `"group"` (breaking for exhaustive matches), `OwnedRow.groupId?: string | undefined` names the group, and the new `IsMember` service (`isMember`, `groupsOf`, with `isMemberNever`) answers membership. It fails closed when it is not provided, like `IsFollower`. The new `owned:group` permit admits a published `group` row to members of its group. A `group` row with no group reads as `private`.
  - **Read scope:** the `member` arm of `OwnedReadScope` gains `groups: FollowingSet` (breaking for code that builds the scope), which is `nobody` without `IsMember`.
  - **Reference rows:** `ReferenceAccess.make({ guards, viewPrivate })` returns `canView(row: ReferenceRow)`, the same `OwnedReadScope`-shaped `readScope`, `policies` and `binding`. A row with no `visibility` (the view has no axis) is visible to everyone. A `followers` row is read by its `followersOf` account and that account's followers, and a `group` row by its group's members. The view-private rung reads everything.
  - **Seams:** `OwnedAccess.relationFacts(accountId, { followersOf, groupId })` asks both seams, failing closed. It never asks about an absent subject.
  - **Compiling the policies:** `OwnedAccess` and `ReferenceAccess` expose `binding`, the `ReadScope.Binding` their `policies` compile against. The owned binding now binds `unapproved` and `group`, and `context.member` is the set `groups`.
  - **Serveability:** `OwnedAccess.serveableAxes` adds `unapproved` (optional, must be `false`), `moderationState` (optional, must be `"approved"`) and `deletedAt` (must be absent). A representation that carries none of them is decided as before.
  - **Docs:** the `OwnedAccess` module docs describe the four role axes (`viewPrivate`, `viewDeleted`, `moderate`, `writeCorpus`) and their fail-closed rule for a role outside the ladder.
  
  Migration: pass `ownerId: undefined` instead of coercing a missing owner to a string, and add `groups` wherever you build a `member` read scope. Give the owned rows your `EntityResolver` hands an `Authorizer` an `unapproved` boolean (`false` for an unmoderated row): like `draft`, a missing `unapproved` now reads as unpublished, so `owned:public` no longer admits the row. `ReadScope.compile` over `OwnedAccess.policies` needs a binding that binds `unapproved` and `group`; use `owned.binding`. An older binding compiles to `Inexact`, which `Cacheability.publicReach` reports as `Undecided`.
- 32ebf2d: **Security (#698), released together with #678's captcha on sends:** passkeys are exempt from `AccountLockoutPlugin`'s account lock, as the one-time codes and magic links are. A WebAuthn assertion is a signature nobody can guess, and a credential id is not secret, so counting passkey attempts let anyone who holds one lock the account. Passkey verification still counts against `IPRateLimitPlugin` and `RateLimitPlugin`. `PhoneOtpService.verifyPhoneNumber` now fires `beforeAuthenticate` (method `phone-otp`, keyed on the signed-in user) before the code is checked.
- a2624ea: Purge expired rate-limit rows (#686). `./sql`'s `purgeExpired` (and so the Alchemy packages' `purgeExpired`) now also deletes the `auth_rate_limits` rows whose window and block have both passed, in one `DELETE`, and `PurgeExpiredResult` gains `rateLimits`, the count it deleted. The drizzle package adds `RateLimitStore.purgeExpired(tables)`, one `DELETE` of the same rows from its rate-limit table. A row inside its window or still blocked stays.
- 211f399: **Security fix (#582, #583), breaking:** `Http.make` and `Http.makeAsync` now rate limit every sensitive endpoint per client address by default, and no spelling of a path escapes the limit. Before, `ipRateLimit` was off unless set, so `Http.make({ services })` served unlimited password guessing, sign-up and OTP, magic-link and reset sends (email bombing, SMS toll fraud) and an unauthenticated PBKDF2 CPU sink on `POST /sessions`. With it set, its rules compared the raw request path exactly and case-sensitively while the router is case-insensitive and ignores trailing, duplicate and percent-encoded slashes and letters, so `/sessions/`, `/Sessions`, `//sessions` and `/%73essions` reached `POST /sessions` with no limit at all, as did every other limited endpoint.
  
  What breaks:
  
  - **`ipRateLimit` is on unless it is `false`.** Omitted (or `{}`), `defaultEndpointRules` apply, so `Http.make` throws, and `Http.makeAsync` rejects, at startup without what the limit needs: a `RateLimiter` in `services` (`RateLimiterConfigError`) and a client address source, `trustedProxy` (`ClientAddressConfigError`). Give the handler both (behind Cloudflare, `trustedProxy: ClientIP.cloudflare` and `RateLimiter.layer()` over a shared `RateLimitStore`), or pass `ipRateLimit: false` to serve without the limit, for example behind an edge that already limits per address or in tests. `ipRateLimit` now accepts `false`, the only opt-out.
  - **Rules match the endpoint the router matched, not the request path.** An `EndpointRateLimitRule`'s `path` is the endpoint's path template as the OpenAPI document writes it (`"/sessions"`, `"/sso/saml/acs/{providerId}"`; the router's `:providerId` form is accepted too), and a `RegExp` rule is tested against that template rather than the concrete path. Rules for fixed paths keep working unchanged; a `RegExp` written against concrete ids (`/^\/sso\/saml\/acs\/acme$/`) must name the template instead. A request is counted only once it routes to an endpoint, so a path no endpoint serves is no longer counted (it answers `404` as before). The limit now runs as router middleware on each auth route, still before the request is decoded or any auth logic runs.
  - **`defaultEndpointRules` cover more endpoints.** Besides sign-in, sign-up, `POST /otp-challenges`, `POST /password-resets`, second-factor verification and `POST /register`, the defaults now limit `POST /email-verifications`, `POST /password-resets/redemptions`, `POST /email-verifications/redemptions`, `PATCH /users/me/password`, `POST`, `PATCH` and `DELETE` on `/multi-factor-enrollments[/current]`, `POST /backup-code-sets`, `POST /google-one-tap-nonces`, `POST /device/code`, `POST /device/token` (300 polls per 15 minutes), `POST /device-authorizations/decisions`, `POST /sso-authorizations`, `POST /sso/callback`, `POST /sso/saml/acs/{providerId}` and `POST /oauth2/token` (60 per minute). The table on `defaultEndpointRules` gives each limit. A deployment that relied on these being unlimited (a backend making many `POST /oauth2/token` calls from one address, say) passes its own `rules`.
  - **`/client/testing`'s `makeServerFixture` serves with `ipRateLimit: false`**, since its one in-process client has no address.
  
  The startup error messages name `ipRateLimit: false`. `docs/ARCHITECTURE.md` no longer claims that the HTTP API provides account lockout: `AccountLockoutPlugin`, `IPRateLimitPlugin`, captcha and the passwordless `resendCooldown` stay opt-in, and their defaults are unchanged.
- 93685f4: **Security hardening (#682), breaking:** `allowMissingClientIp: true` no longer starts a handler that would refuse every rate-limited request, and the magic link and the email-verification resend get the 60-second resend cooldown the OTPs have.
  
  - **`allowMissingClientIp: true` without a `trustedProxy` refuses to start.** Under `Http.make` a Web `Request` has no socket address, so with no `trustedProxy` no request has one, and every request the IP limit (`ipRateLimit`), an `IPRateLimitPlugin` or the dynamic client registration limit covers was answered `429`. `Http.make` now throws `ClientAddressConfigError`, and `Http.makeAsync` rejects with it, whenever one of those limits is on with no `trustedProxy`, whether or not `allowMissingClientIp` is set; the error's message says why when it is. Give the handler a `trustedProxy` (for example `ClientIP.cloudflare`), or pass `ipRateLimit: false`, still the only way to serve without the IP limit. With a `trustedProxy`, a request whose forwarded address is missing or unusable is refused with `429` on a limited endpoint as before.
  - **Magic link and email verification have a 60 s `resendCooldown` by default** (was off for the magic link, and absent for email verification), as the email and phone OTPs have since #590; `0` turns it off. `MagicLinkConfig.resendCooldown` defaults to `60_000`. `EmailVerificationConfig` gains `resendCooldown` (default `60_000`): `resendVerification` fails with `ResendTooSoonError`, sending nothing and keeping the outstanding link usable, when the user's newest token is younger than it. `POST /email-verifications` and the `AuthLifecycleService` sign-in and duplicate sign-up resends answer a resend inside the window as they answer any other, so it never tells an unverified account from an unknown address.
  - **`EmailVerificationStore` has a new method, `getLatestByUserId(userId)`**, the user's verification with the greatest `createdAt` or `null`, which the cooldown reads. The `./sql` store, `EmailVerificationStoreKV` and effect-auth-drizzle's token store implement it; a custom store must add it.
  - **The default IP limits stay**, and the README and `ipRateLimit`'s TSDoc now show how to override one endpoint: the first matching rule wins, so a rule ahead of `...Http.defaultEndpointRules` (for example a higher `POST /oauth2/token` limit for a confidential client's backend calling from one address) replaces that endpoint's default and keeps the rest.
- f43b53d: **Security fix (#684):** every unauthenticated send is capped per recipient, so clients spread across many addresses can no longer flood one email address or phone number with codes and links (email bombing, SMS toll fraud).
  
  - **The cap.** `EmailOtpService.send`, `PhoneOtpService.send`, `MagicLinkService.send`, `PasswordResetService.requestPasswordReset` and `EmailVerificationService.resendVerification` allow at most 5 sends per recipient and purpose an hour by default. A new `recipientSendLimit` option on each service's config (`RecipientSendLimit`: `{ max, windowMs }`) changes it, and `false` turns it off. A send past it fails with `RateLimitError` (`429` over HTTP, `retryAfter` set to what is left of the window). The cap comes on top of the `resendCooldown`s and the OTP failure backoff, and counts only the sends they let through. `PhoneOtpService`'s `phone-verification` sends count too.
  - **No enumeration.** The cap counts a request whether or not the address has an account, so an unknown address is refused exactly as a known one. `POST /email-verifications` and the `AuthLifecycleService` sign-in and duplicate sign-up resends answer a capped resend as they answer any other, as they do inside the cooldown.
  - **Storage.** The counts go through the existing `RateLimitStore`, under `recipient-send:<purpose>:<digest>` keys, where the digest is `hashToken` of the normalized address: no raw address is stored. The five services therefore now require a `RateLimitStore` in their layer's context. `layerKV`, `./sql`'s `layer` and `Testing.memoryStores` already provide one; a hand-built composition adds one (`RateLimitStoreKV` over a `KeyValueStore`, for example). `Testing.memoryRateLimitStore` is a map-backed one for tests.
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
- 68faced: `SessionCookieCache`'s gate attributes are now an Effect `HashSet<string>` instead of a native `ReadonlySet<string>`, matching `UserService`'s `serverOnlyAttributes`: `sessionCacheGateAttributes` yields one, and `encodeSessionCacheCookie` / `decodeSessionCacheCookie` take one as their `gateAttributes` argument (#443).
  
  **Breaking:** a caller that passes a native `Set` as `gateAttributes` must pass a `HashSet` instead. Migration: `HashSet.fromIterable(set)`.
- b96f201: **Security hardening (#669), breaking:** no hook ever sees a raw session token. `beforeValidateSession` and `beforeSignOut` now receive the session's stored id, `hashToken(token)` (the SHA-256 digest `session.id` already carries), instead of the token the client presented, so a plugin can no longer read, log or forward the credential. This completes #581, which moved every response body, cache cookie and after-hook to the stored id.
  
  - **Both hooks are observe-or-deny.** A plugin refuses the validation or the sign-out by failing, as before. What the hook returns is no longer read back: `SessionService.validateSession` and `invalidateSession` look up and delete the session the presented token names, so a hook cannot rewrite the token or redirect the operation to another session.
  - **Migrating a plugin:** compare `ref.sessionId` with `session.id` (or `hashToken(token)`), not with the cookie value. A plugin that rewrote the token has no replacement; validate a different credential before calling the service instead.
- c50edb9: Security fix: a sign-up can no longer set authority-bearing attributes (#580). An unauthenticated `POST /users` carrying `attributes: { role: "admin" }` created an admin, because `UserServiceConfig.serverOnlyAttributes` was enforced only on `updateUserAttributes`.
  
  - **Breaking:** `POST /users` now keeps only the `attributes` keys named in the new `signUpAttributes` option of `Http.make` / `Http.makeAsync` (also the third argument of `groupLayers` and `usersGroupLayer`). The default is none, so a client that set attributes at sign-up must have them listed there. A key the list doesn't name is dropped without an error; the kept attributes may take at most `SIGN_UP_ATTRIBUTES_MAX_BYTES` (4096) bytes as UTF-8 JSON, and a larger bag is refused with `400`.
  - `EmailPasswordService.signUp` (and so `UsernameService.signUp`) and `AuthLifecycleService.signUp` always drop, whatever the allow-list says and after the `beforeSignUp` hooks, the `UserService`'s server-only attributes (default `["role"]`) and the new `SIGN_UP_PROTECTED_ATTRIBUTES`: the ban keys (`banned`, `banReason`, `banExpires`), the SCIM keys (`scimUserName`, `scimDeactivated`, `scimExternalId`) and `isAnonymous`. Set those after the user exists, through `AdminService` or SCIM. Anti-enumeration stand-in users carry the same stripped attributes.
  - `./client/testing`'s `makeServerFixture` takes `signUpAttributes` too.
- 63e45ac: **Security fix (#685), breaking:** the OAuth and OIDC SSO callback `state` is single-use. Before, `SsoService.handleCallback` (`POST /sso/callback`) and `OAuthService.handleCallback` / `signInWithCallback` / `linkAccount` read the state with `OAuthStateStore.get` and deleted it only after a successful code exchange, so a state stayed valid for its whole 10-minute window after a failed exchange, and two concurrent callbacks carrying it both passed the check. A captured callback could be replayed. Each callback now spends the state first, with an atomic get-and-delete, and refuses any later use, successful first use or not.
  
  - **`OAuthStateStore` replaces `get` and `delete` with `consume(state)`** (breaking for a store you implement): atomically fetch and delete the entry, `null` when it is unknown or already consumed. Two concurrent callers passing the same state must not both receive it. `./sql`'s `makeOAuthStateStore` (SQLite, D1 and PostgreSQL) implements it as one `DELETE … RETURNING`; `oauthStateStoreKV` runs its read and remove under a semaphore the store owns, which makes it atomic within one process only, since a `KeyValueStore` has no get-and-delete. Behind several instances sharing one backend, use `./sql` or a store with a native atomic consume (Redis `GETDEL`).
  - **A replayed callback fails** with `OAuthStateNotFoundError` (message "OAuth state not found, expired or already used") from `OAuthService`, and with `SsoError` ("SSO state not found, expired or already used") from `SsoService`, which `POST /sso/callback` answers with `400`. `linkAccount` now spends the state before it checks the provider, so a state presented for the wrong provider is spent too.
  - The SAML `RelayState` was already single-use: it lives only on its `AuthnRequest` record, which `SamlReplayStore.consume` spends. Regression tests now replay the ACS POST as well.
- e57ea3c: Add `Testing.sessionServiceLayer({ users, config? })`, `Testing.apiKeyServiceLayer({ keys?, config? })` and `Testing.memoryApiKeyStore` (also part of `Testing.memoryStores`) to `./testing`: `SessionService` and `ApiKeyService` over seeded in-memory stores, so tests need not assemble them by hand.
- e1770e3: Security fix (#584): `trustedProxy: { hopCount }` no longer lets a client choose its own rate-limit key on a Web `Request`. A Web `Request` (what `Http.make` handles) has no socket address, but `resolveClientIP` indexed the chain as though the socket peer were its last entry, so it selected one entry too far left: under `hopCount: 1` an honest client behind one proxy (`X-Forwarded-For: 203.0.113.9`) was refused with `429`, while a client that prepended a fresh value to every request (`X-Forwarded-For: 10.9.9.<i>, 203.0.113.9`) got a fresh bucket each time and was never limited. The same address feeds `ipRateLimit`, `IPRateLimitPlugin`, the `/register` limit and every hook that reads `ClientIP`.
  
  With no socket address, `hopCount: n` now selects the `n`-th header entry from the right, the one the outermost trusted proxy wrote; with a socket address the arithmetic is unchanged. Under both `hopCount` and `trustedProxyCidrs`, header entries are now parsed as single IPv4 or IPv6 literals (IPv6 canonicalised as RFC 5952, IPv4-mapped IPv6 as dotted IPv4, as `ClientIP.trustedHeader` already did): a selected entry, or one a trusted proxy wrote, that is not an IP literal (`garbage`, a hostname, `203.0.113.9:443`, `[2001:db8::1]`) resolves no address instead of becoming a key, and `trustedProxyCidrs` no longer skips such an entry to reach one further left. A `hopCount` that is not a non-negative integer resolves no address.
  
  Migration: under `Http.make`, a `hopCount` set one higher than the number of proxies to make the old arithmetic work should now be the real number of proxies; `hopCount: 0` there trusts no header entry and resolves no address. A request whose address no longer resolves is refused with `429` on rate-limited endpoints, never let through.
- 88cd0a1: Security fix (#591): WebAuthn challenges are bound to their ceremony, user verification is enforced, and registration stores the attested credential.
  
  - **Ceremony binding.** `WebAuthnChallenge` gains a required `ceremony: "registration" | "authentication"` (`Auth.MultiFactor.WebAuthnCeremony`, with `isWebAuthnCeremony`). `verifyRegistration` refuses an authentication challenge and `verifyAuthentication` a registration one, so a user-bound login challenge can no longer be answered with an attestation that registers an attacker's key on the victim's account. A stored challenge with no known ceremony reads as `null`, so challenges in flight at upgrade must be reissued.
  - **`verifyRegistration(userId, challenge, response)`** now takes the signed-in user's id first (from the session, never the request) and refuses a challenge issued to anyone else; the credential is filed under that id.
  - **User verification.** `userVerification: "required"` is enforced in both ceremonies: a response without the UV flag is refused. `RegistrationResult` and `AuthenticationResult` report `userVerified`, `backupEligible` and `backupState` (`AuthenticatorFlags`); `RegistrationResult.verified` is replaced by `userVerified`. A backup state on a credential that is not backup eligible is refused.
  - **Registration storage.** The stored credential id is the one inside the attestation, which must equal `response.credentialId`, and an id already registered (to any user) is refused rather than overwritten.
  - **Smaller checks.** A `clientDataJSON` with `crossOrigin: true` is refused, an ES256 key must be on P-256, and a malformed public key fails with `WebAuthnVerificationError` instead of a defect.
  - **Stores.** `ChallengeStoreKV` persists the ceremony. `./sql` keeps it in a new table, `auth_webauthn_challenge_ceremonies` (run `migrate`; D1 and Alchemy Postgres deployments pick it up through `AuthSchema`), and `ChallengeStore.delete` now runs in a transaction. `./testing` adds `challengeStoreConformance`.
  
  Migration: pass the session's user id as the first argument of `verifyRegistration`; read `userVerified` instead of `verified`; a custom `ChallengeStore` must store and return `ceremony` (check it with `Testing.challengeStoreConformance`).

### Patch Changes

- ea7f4ea: The JSON:API conversion of the HTTP tier is complete (#205, slice 6). Every endpoint effect-auth designs is a JSON:API resource operation; the endpoints whose wire format another specification fixes (RFC 8628's `/device/code` and `/device/token`, OAuth 2.0 / OIDC's `/oauth2/*`, RFC 7591 / 7592's `/register`, RFC 8414 and OIDC discovery, the JWKS, the SSO callbacks and SAML metadata, and SCIM 2.0) keep it as the RFC tier, recorded in [ADR-0024](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/adr/0024-json-api-http-tier.md). No endpoint's behaviour changes in this release.
  
  - **Migration guide:** [docs/guides/jsonapi-migration.md](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/jsonapi-migration.md) maps every removed route to its replacement in one table, with the store-contract changes (`getMemberById`, `getTeamMemberById`, `getOrgRoleById`, the `TeamMember` and `OrgRole` ids, `addTeamMember(record)`), the client method changes and the status-code changes.
  - **Endpoint reference:** the README's "HTTP endpoint reference" lists the JSON:API resources and the RFC tier, each RFC endpoint with its specification and wire format.
  - The doc comments on the `./http` groups (`Http.sessionsGroup`, `Http.adminUsersGroup`, `Http.impersonationsGroup`, `Http.oauthClientsGroup`, `Http.ssoProvidersGroup`, `Http.ssoAuthorizationsGroup`, `Http.tokensGroup`, `Http.deviceAuthorizationsGroup`) no longer name the routes they replaced.
  - The RFC tier is pinned by tests: the OpenAPI document declares `application/vnd.api+json` on every resource group and on no RFC-tier endpoint, each RFC endpoint's media type is checked on the wire, and the browser client may call only routes the contract serves.
- f49ee5d: Drop redundant default type arguments from the published declarations (`Redacted.Redacted<string>` is now written `Redacted.Redacted`, `Effect.Effect<A, E, never>` is `Effect.Effect<A, E>`, and so on); every type is unchanged (#503). Values that were stringified with `String(…)` are now converted explicitly: an OAuth profile id that is neither a string nor a number becomes `""` rather than `"[object Object]"`, the unsupported `id_token` algorithm error formats the header value (`"HS256"`), and a Twilio error body whose `code` or `message` is not a string is rendered as JSON.
- cc2bac6: Import Effect's helper modules (`Array`, `Option`, `Predicate`, `Record`, `Schema`, `String`) from their own entry points (`effect/Array`, …) rather than the `effect` barrel. The emitted `dist/` and `.d.ts` change their import specifiers only; no API or behaviour changes.

## 0.2.0

### Minor Changes

- 55637b0: `Cacheability.publicReach` and `publicReachByType` add a drift guard for viewer-less caches (#191). They compile each resource type's read scope for the anonymous principal and classify the type. `All` means every row is public, so a cache may admit the type wholesale. `Some` means only the rows a filter admits are public: check each representation with `publiclyServeable`. `None` means no row is public. `Undecided` means the policies read rows in a way a scope can't express, and it never counts as public. Pin the result in a test: a policy change that moves a type from public to owned then fails the build, where a hand-kept list of public types would go stale without anyone noticing.
- 1cacf66: Drop the error paths for drawing randomness, which cannot fail: Effect 4.1's `SecureRandom` has a `never` error channel (#520). `generateVerificationToken` and `generateMagicLinkToken` now return `Effect<string>` (was `Effect<string, AuthError>`); a `catchTag("AuthError", …)` on either can go. `generateState` and `generateNonce` drop a no-op `Effect.orDie`. The services' own signatures are unchanged; they no longer produce an `AuthError` they could never raise.
- 7f12561: The in-memory stores and `EntitySlice` use Effect collections instead of native `Map`s and `Set`s (#443).
  
  Migration (these are test and single-process helpers):
  
  - Every `memory*Store` that took a pre-seeded `Map` now takes a `MutableHashMap` from `effect`: `memorySessionStore`, `memoryMultiFactorStore`, `memoryTrustedDeviceStore`, `memoryOtpSecondFactorStore`, `memoryOAuthAccountStore`, the four `memoryOidc*Store`s, `memoryIdentifierStore`, `memoryAccountLockoutStore`, `memoryOrganizationDomainStore`, `memorySamlReplayStore`, `memoryScimConnectionStore` and `memoryPolicyStore` (its `policies`, `templates` and `links`). `MemoryUserTable`'s `users` and `passwordHashes` are `MutableHashMap`s too. Build one with `MutableHashMap.empty()` or `MutableHashMap.fromIterable(entries)` and read it with `MutableHashMap.get` (an `Option`), `MutableHashMap.values` and `MutableHashMap.size`.
  - `EntitySlice.entities` is a `HashMap<string, Entity>`. Build slices with `Entity.slice` and read them with `Entity.getEntity`, as before; code that read `entities` directly uses `HashMap.get`.
  - `./client/testing`'s `makeServerFixture` returns `sessions`, `usersById`, `identifierRecords` and `domainRecords` as `MutableHashMap`s and `publishedDnsDomains` as a `MutableHashSet` (`MutableHashSet.add(fixture.publishedDnsDomains, domain)`).
- 47534bb: `purgeExpiredKV` no longer requires `KeyValueStoreKeys` (#521). Without one, it finds the records through the `KeyValueStore`'s own `keys`, new in Effect 4.1, so it runs over any store, `KeyValueStore.layerMemory` included. `KeyValueStoreKeys` stays as an optional prefix listing for backends that list one prefix more cheaply than they list every key, such as a large or shared Workers KV namespace, or Redis. When it is provided, the purge uses it.

### Patch Changes

- 3c140a6: Ship `CHANGELOG.md` in the published tarball, so the release notes can be read from `node_modules` (#545).
- e52a95d: Pay down oxlint adoption allowances (#503): `AuthDatabase.delete` drops its unused type parameter, and the core's message catalog, header detection and client session refresh are rewritten without behaviour changes for valid inputs.
- 4c48eb4: `./saml`: the tamper check on `InResponseTo` reads the values from the raw XML rather than from node-saml's `profile.inResponseTo` (#532). node-saml 5.2 fills that field from the signed confirmation data, so on 5.2 the check compared the signed value with itself and never fired. A rewritten Response attribute is rejected again on both 5.1 and 5.2. So is any second `InResponseTo` anywhere in the document that disagrees with the signed one.

## 0.1.0

### Minor Changes

- 68709bf: The API layout: directory structure, package exports, service classes and naming conventions.
  Highlights:
  
  - The package is published as `@thomasfosterau/effect-auth` (the bare `effect-auth` npm name
    belongs to an unrelated package), and the client as `@thomasfosterau/effect-auth/client`.
  - Feature modules live in lowercase cluster directories (`email/`, `http/`, `oauth/`,
    `password/`, `plugins/`, `multifactor/`), and the package publishes
    per-cluster subpath exports (`@thomasfosterau/effect-auth/email`, `.../http`, ...) alongside
    the root export. Authorization and session management are deliberately _not_ clusters: their
    modules (`Policy.ts`, `Entity.ts`, `Authorizer.ts`, `Protected.ts`, `Rbac.ts`,
    `SessionService.ts`, `SessionStore.ts`, `UserStore.ts`, `TrustedDevice.ts`, …) sit flat in
    `src/` and are reached from the root (`Auth.Policy.permit`, `Auth.Rbac.layer`,
    `Auth.SessionService`), with no `./authz` or `./session` subpath.
  - Service tag strings and exported type names match their class names exactly, and every
    acronym follows Effect's Pascal-case convention — `ApiKeyService`, `OidcProviderService`,
    `JwtService`, `ScimService`, `SsoService`, `SamlVerifier`, `EmailOtpStore`,
    `OtpSecondFactorService`, `SmsSender`, and the `Auth.Http` cluster namespace. Only
    SCREAMING_SNAKE constants (`DEFAULT_OIDC_SCOPES`, `SCIM_USER_SCHEMA`) and protocol wire
    values (HTTP paths, operationIds, `SAMLResponse` form fields, `type: "oidc" | "saml"`)
    keep their all-caps spelling.
  - There are no `*Shape` interfaces; an implementation's type is `typeof FooService.Service`.
  - Services resolve their store and session/hook dependencies once at Layer construction, so
    method signatures carry `R = never` and dependencies are wired into the service layer rather
    than threaded through each call.
  - Most services use Effect's `Crypto` service rather than `node:crypto`; a layer built from a
    raw `make` needs `Crypto.Crypto` (or a test double) in context.
  - Constructors are module-scoped `make` / `layer` exports.
- 106bb64: `makeAuthorizationMiddleware` takes the guard's name as its first argument: `makeAuthorizationMiddleware("RequireDocRead", input)`. The name is the guard's TypeScript type, so attaching one guard to an endpoint and providing only another guard's `.layer` is a compile error rather than a runtime missing-service failure (#320). Two guards built with the same name literal share a type, so a mix-up between them is not caught at compile time.
  
  The name must be one non-empty string literal. A `string`, a template pattern such as `` `${string}Guard` ``, a union or `""` is a compile error: the first three would widen the guard's type to the others', and the last names no guard. The name also labels the runtime tag, `@effect-auth/AuthorizationMiddleware/<name>#<n>`, which stays unique per call.
  
  The middleware's types are checked rather than widened to `any`, so an attached guard's requirements (`Authorizer`, `CurrentPrincipal`, and the input's own services other than the router's per-request ones) appear in the endpoint's layer requirements. New export: `AuthorizationRequires`. `AuthorizationMiddlewareClass` and `AuthorizationMiddlewareInstance` take the name as an optional second type parameter, defaulting to `string`.
- 95f9ba6: Add the two viewer-less-cache questions, kept apart (#191). `Cacheability.publiclyServeable(axes)`
  answers whether a representation may be stored in and served from a cache with no viewer in its key,
  failing closed on every declared axis (a present value must be exactly the serveable literal; a
  required axis that is absent is not serveable; an `absent: true` axis such as `deletedAt` refuses any
  value). `OwnedAccess.serveableAxes` are those axes derived from the owned-read policy, and admit a row
  exactly when every viewer, anonymous included, may see it. `Cacheability.bypassesForFreshness(guards,
  axes)` answers the separate question of whether the current viewer must be routed around a
  public-only cache, and `Cacheability.shouldIncludeDeleted(guards, viewDeleted)` requires both the
  opt-in and the rung. The module documents the `private, no-store` rule for any response rendered
  after a principal was resolved, and the ordering that makes it enforceable.
- 29d011c: Client IP resolution can trust one named header. `TrustedProxyConfig` has a third form, `{ trustedHeader: "<name>" }`, which reads only that header and takes it as the client address when it holds exactly one IPv4 or IPv6 address. An accepted IPv6 address is canonicalised (RFC 5952) and an IPv4-mapped one becomes dotted IPv4. An absent, empty or malformed value, a comma-separated list, or duplicate headers fall back to the socket address; a Web `Request` under `Http.make` has none, so then no address resolves (#358). `X-Forwarded-For` and every other header are never read.
  
  Two named forms sit on the `ClientIP` service. `ClientIP.trustedHeader(name)` builds that configuration, and `ClientIP.cloudflare` is the preset that trusts `CF-Connecting-IP`. Pass either as `trustedProxy` to `Http.make`, or to `clientIPLayer`, so per-IP rate limits key on the visitor's address behind Cloudflare. The trust assumption is opt-in: it holds only when the app is reachable solely through that edge, and the TSDoc and README state it.
- afd57ae: Time is read from the `Clock`, and instants from outside are decoded rather than trusted (#443). **Breaking** for these call sites:
  
  - `makeIdentifier` and `PolicyStore.makeLink`: `now` is now **required**. Pass the caller's time, e.g. `now: yield* DateTime.nowAsDate`.
  - `isBanned(user)` now returns `Effect<boolean>`, reading the `Clock`, so `TestClock` decides when a ban lapses: `const banned = yield* isBanned(user)`.
  - `Testing.sessionFor(user, now)` now returns `Effect<SessionWithUser, SchemaError>`, failing on an Invalid Date instead of building one.
  - `Http.fromSessionWithUserView(view)` (`./http`) now returns `Effect<SessionWithUser, SchemaError>`: the remote server's epoch millis are decoded with `Schema.DateFromMillis`. `RemoteSession`'s `read` reports an undecodable instant as a `RemoteSessionError` ("Session read body did not decode").
  
  effect-auth/sql decodes stored epoch-millis columns with `Schema.DateFromMillis`; a value outside the `Date` range fails as an `AuthError` instead of producing an Invalid Date.
  
  effect-auth/saml reads `NotOnOrAfter` instants as UTC via `DateTime`, and **rejects** an instant with no time zone (SAML `xs:dateTime`s must carry one) or one that does not parse, where it used to read a zone-less instant as the server's local time and ignore an unparseable one.
- c1b0737: The browser client, SQL storage and SAML now ship as subpaths of the core (ADR-0022), not as packages of their own:
  
  - `@thomasfosterau/effect-auth/client` — the typed browser client and its observable session store (formerly `@thomasfosterau/effect-auth-client`). Its in-memory server fixture is `@thomasfosterau/effect-auth/client/testing` (formerly `@thomasfosterau/effect-auth-client/testing`).
  - `@thomasfosterau/effect-auth/sql` — every store it covers over `effect/sql`, the `auth_*` DDL and `migrate` (formerly `@thomasfosterau/effect-auth-sql`). It adds no dependency: `effect/sql` ships in `effect`. New: `authTableNames`, the tables the DDL creates.
  - `@thomasfosterau/effect-auth/saml` — the `SamlVerifier` over `@node-saml/node-saml` (formerly `@thomasfosterau/effect-auth-saml`). `@node-saml/node-saml` (`^5.1.0`) is a new optional peer of the core, imported only by this subpath, which is Node-only.
  
  The root barrel reaches none of the three, nor `@node-saml/node-saml`. Replace each former package import with its subpath and depend on `@thomasfosterau/effect-auth`.
- 416fc73: A store's `createUser` receives the login handle the user is created with, as an optional `identifier` (`NewUserIdentifier`: `type`, normalised `value`, `verified` and, when verified, `verifiedAt`) on `CreateUserInput`, `OAuthCreateUserInput`, `MagicLinkCreateUserInput`, `EmailOtpCreateUserInput`, `PhoneOtpCreateUserInput` and the `AdminUserStore.createUser` and `ScimUserStore.create` inputs. Email and password sign-up, magic link, email OTP and phone OTP sign-up, OAuth, SSO and Google One Tap first sign-in, SCIM provisioning (its `userName`) and admin creation (its primary email, trimmed and lower-cased) pass it. A store that keeps the address on the user row writes it there on insert, so a `NOT NULL` address column works with core sign-up; a store that keeps identifiers in a table of their own ignores the field (#380).
  
  Each of those `createUser` seams resolves to a `CreateUserResult`, `{ user, created }`, where `created` is `true` only when the call inserted the user. A writer that finds or creates on the address reports `created: false` for a user who already existed, and the flow fails with the address in use (`IdentifierTakenError`, mapped to each flow's own error) without writing anything to that user: no password, no linked account, no verified address (#406).
  
  `createUserWithIdentifier(identifiers, identifier, create)` creates the user and claims the handle. A `create` that reports `created: false` fails with `IdentifierTakenError` and claims nothing. After a fresh insert, a claim that finds the handle already held by the new user succeeds with that record (marked verified when the flow asked for a verified handle), and a handle another user holds fails with `IdentifierTakenError`, both when the claim loses and when the store's unique index rejects the user row's insert. When the lookup that tells those cases apart fails, `create`'s own error is the result.
- 2d26680: Add a credential class to the resolved principal, distinguishing an interactive session
  (the session cookie) from a machine credential (an `Authorization: Bearer/Token` header —
  the same delivery path a consuming app's own API-key middleware would use), and gate
  minting a new API key on it (#198).
  
  - `Authorizer.CredentialClass` (`"interactive" | "machine"`) and `Authorizer.CurrentCredential`
    — a `Context.Service`, mirroring `CurrentPrincipal`, carrying how the current principal
    authenticated. Kept as its own service rather than folded into the principal entity or the
    session record: neither a bare `EntityRef` nor a machine credential (which has no
    `Types.Session`) has a natural place to carry it, and a separate tag lets non-HTTP callers
    (a worker, a CLI, an RPC handler) provide it without fabricating either.
  - `Authorizer.authorize`/`check` merge `CurrentCredential`, when present, into the decision's
    `context.credentialClass` attribute — visible to declarative policies
    (`Condition.attr("context", "credentialClass")`) and custom policy predicates alike, not
    just to the HTTP layer. The ambient value always wins over anything a caller passes in
    `AuthorizeInput.context.credentialClass`, so a call site cannot spoof its own class.
  - `Http.AuthMiddleware`/`OptionalAuthMiddleware` now also provide `CurrentCredential`
    alongside `CurrentPrincipal`: `"interactive"` for the session cookie, `"machine"` for the
    `Authorization` header. `Http.credentialClassFromRequest` exposes the same classification
    for handlers built outside the middleware.
  - The built-in `POST /api-keys` (`apiKeyCreate`) endpoint now requires an interactive
    credential, failing with `Forbidden` (403, added to its error union) for a bearer-delivered
    session — closing the concrete case this issue named ("a key can mint a key") for the
    API surface this library ships, and giving consuming apps the same primitive
    (`CurrentCredential` + a declarative policy) to gate their own sensitive, session-only
    operations.
- aa7b6e6: Sends that would reveal whether an account exists now go through a host scheduler seam, and every other send is awaited inline again (#196).
  
  - **`DeliveryScheduler`** is the host's way to run work after the response. `DeliveryScheduler.waitUntil(fn)` is for Cloudflare Workers' `ExecutionContext.waitUntil`, and `DeliveryScheduler.forkDetach` (the default) is a detached fiber for long-lived servers. Each send reads the scheduler from the calling fiber, so providing it per request works even when the services are built once.
  - **Off the response path:** the sign-up verification email and existing-account notice, the magic link with `disableSignUp`, email OTP `sign-in` with `disableSignUp` and `forget-password`, phone OTP `sign-in` with `disableSignUp`, and the password-reset email. These flows hand the send to the scheduler whichever callback they were given. A failed send never fails the request: it is logged, counted on `effect_auth_delivery_sends_total`, and passed to the new `afterDeliveryFailure` hook, which `AuditPlugin` logs as `auth.deliveryFailure`. None of these record the message's token or code.
  - **Inline again:** `emailCallbacks` / `smsCallbacks` await their send, so a failed magic link, code, verification email, change-email or delete-account mail, or second-factor code fails the flow that sent it, where existence isn't hidden. Previously every derived send was detached.
  - A failed sign-up send no longer fails the sign-up with `EmailVerificationError`.
  - `EmailVerificationService.createVerification` and `resendVerification` take an optional `{ offResponsePath }`.
  - `EmailSender.logging` and `SmsSender.logging` are explicit development transports. They log each message's recipient and purpose and send nothing.
  - `Testing.inlineDeliveryScheduler` runs detached sends in place for tests.
  - The README's new "Delivery" section lists each flow's posture and the reason for it.
  
  effect-auth-resend adds `layerConfig`, which reads `RESEND_API_KEY` (or a `Config` you pass) and fails the layer's construction when it is missing or empty. There is no no-op fallback; use `EmailSender.logging` explicitly in development.
- 51edf74: Built for Effect `4.1` (#501, #499).
  
  **Breaking peer ranges:** every package above now requires `effect ^4.1.0`, and the Alchemy packages require `alchemy` `2.0.0-beta.85` (effect-auth-alchemy-postgres also `@effect/sql-pg ^4.1.0`). Effect 4.1 removed the root `Crypto` module in favour of `effect/crypto`; alchemy beta.84 and earlier import that removed module, and beta.85 peers on `effect ^4.1.0` itself.
  
  **Breaking — randomness and digests come from `effect/crypto`.** Services that yielded `Crypto.Crypto` now yield `SecureRandom.SecureRandom`, and the ones that hash (OAuth PKCE, the OIDC provider, WebAuthn, `HaveIBeenPwnedPlugin`) also yield `Digest.Digest`. Every `static layer` still provides both through `PlatformCrypto.layer`, so only code that builds a service from its raw `make` changes: provide `SecureRandom.layerWebCrypto` and `Digest.layerWebCrypto` (or your own implementations) where it provided `Crypto.Crypto`. The OTP primitives that took a `Crypto` instance (`generateBase32Secret` and friends) take a `SecureRandom` service instead. `OAuthProvider.generateAuthorizationUrl`, `generatePKCE` and `SsoService.signIn` add `Digest.Digest` to their requirements.
  
  `layerMemoryKeyValueStore` implements `KeyValueStore.keys`, which Effect 4.1 added to the interface. effect-auth-alchemy-cloudflare's `D1Client` names its driver (`SqlClient.driver` is `"d1"`).
- 8d904a6: Built for Effect `4.0.0-rc.118`.
  
  Every package above requires `effect >=4.0.0-rc.118`. The published `dist/` imports rc.118's module paths (`effect/http-api`, `effect/http`, `effect/sql`, `effect/persistence`, `effect/process`, and so on), which earlier Effect releases don't have, so install `effect` and any `@effect/*` companion at rc.118 or later.
  
  - **An empty encryption secret is a configuration error.** The stock config providers read an empty environment variable as absent, which would silently turn encryption at rest off. So `JWT_ENCRYPT_PRIVATE_KEY_SECRET=""`, `OAUTH_ENCRYPT_TOKENS_SECRET=""` and `TWO_FACTOR_ENCRYPT_SECRET=""` fail `jwtServiceConfig`, `oauthServiceOptionsConfig` and `multiFactorConfig` at startup with a `ConfigError` naming the variable ("set but empty"). An **unset** variable means encryption is off. Unset or fix any such variable that your templating or secrets manager renders as `""`. Empty `JWT_ISSUER` and `TRUSTED_DEVICE_SECRET` fail as missing, and an empty `TRUSTED_DEVICE_MAX_AGE_MS` uses its default (#252).
- b165354: **Security — magic link, email OTP, Google One Tap and SSO no longer hand the prover an account whose password someone else chose (#440, following #425).** Each of these flows promotes an email address held unverified to verified when the caller proves it (the link, the code, or the IdP's verified email claim), then signs the caller in. That address's account was created by a sign-up that proved nothing about it, so a squatter who signed up with someone else's address and a password they know kept that password, and their sessions, once the real holder signed in this way. Now, as `AuthLifecycleService.verifyEmail` does since #425, the first proof of an address clears the account's password and revokes all of its sessions before marking the address verified. Signing in to an account whose address is already verified changes nothing.
  
  **Breaking — `EmailPasswordStore` is now required** by `MagicLinkService`, `EmailOtpService` and `GoogleOneTapService` (at layer construction) and by `SsoService`'s callback methods (in their context), to clear the password. An app that runs one of these flows must provide an `EmailPasswordStore`: effect-auth/sql's `makeEmailPasswordStore`, or the app's own, with the `clearPasswordHash` that #425 added.
- cc67083: Framework packages, form components, and adapter reworks.
  
  - The Svelte binding moved out of the client into its own package, `@thomasfosterau/effect-auth-svelte`, authored as Svelte 5 runes `.svelte` components, with six out-of-the-box headless form components: `SignInForm`, `SignUpForm`, `PasswordResetRequestForm`, `PasswordResetConfirmForm`, `MagicLinkForm`, `EmailOtpForm`. The client package no longer has `./react`, `./svelte`, `./vue`, or `./types` subpaths; wire types come from the core package's `Http` namespace, and the client's `emailOTP`/`phoneOTP` sections are now `emailOtp`/`phoneOtp`.
  - `@thomasfosterau/effect-auth-drizzle` supports PostgreSQL, SQLite, and MySQL through per-dialect table modules (`Pg`, `Sqlite`, `MySql`) over a structural database seam, and its store modules are namespaced with `make`/`layer` exports (`SessionStore.make`, `UserStore.layer`, `Requests.layer`, ...).
  - `@thomasfosterau/effect-auth-alchemy-cloudflare` was rebuilt: the bespoke D1 wrapper and hand-rolled stores are gone; a D1-backed `SqlClient` now drives the shared `@thomasfosterau/effect-auth/sql` stores, and the `AuthSchema` resource runs through the real Alchemy engine.
- fa438cf: `IdentifierStore.create` gains a typed refusal, `IdentifierRefusedError`, for an identifier a store cannot hold by its own shape: a store that keeps one email per user refuses a second, and an emails-only store refuses any other type. `claimIdentifier` passes it through. SCIM answers it with `409` and `scimType: "uniqueness"` instead of a `500`, so a `userName` change on a one-email store reaches the IdP as a request to reconcile. The other flows (sign-up, email change, username, phone number, admin extras) report it as an `AuthError`, as before, through the new `refusalAuthError` (#379).
  
  effect-auth-drizzle's `SingleTableIdentifierStore` raises `IdentifierRefusedError` where it raised `AuthError` for those two refusals; a user with no row is still an `AuthError`.
- 9ff7ded: `IdentifierStore.replace(from, to)` swaps one of a user's identifiers for a new value: it claims `to` and releases `from` as one change, so the user is never left holding neither. A store with transactions writes both at once; a store without them claims `to` before it releases `from`. It resolves to the replacement, or `null` when the user does not hold `from`, and fails with `AuthError` when another user holds `to`'s value, as `create` does. `replace` is a required member of the contract, so a custom `IdentifierStore` implements it (see `docs/guides/byo-stores.md`). `memoryIdentifierStore` and `IdentifierStoreKV` implement it, and `replaceInputError` gives an implementation the shared refusal for a `to` with another user, another type, `from`'s own id or the same value. Of two concurrent replaces of the same `from`, the in-memory store lets one succeed; `IdentifierStoreKV` checks `from` before it writes and releases it unguarded, so both can succeed and leave the user holding both new values.
  
  `replaceIdentifier(store, from, to)` calls it with readable failures: `IdentifierTakenError` when another user holds the value, `IdentifierNotFoundError` when the user does not hold `from` (including when the store refused `to` because a concurrent replace of `from` already gave the user that value), `AuthError` for other store failures.
  
  `AccountManagement.confirmEmailChange` changes the user's email of record through `replaceIdentifier`, then releases any other email the user holds; a user with no email claims the new one. If the email of record changes during the confirmation, it succeeds when the user already holds the new address (a double-submitted confirmation) and otherwise fails with `AccountTokenError`, keeping the token. A user with no email whose claim finds the address already theirs succeeds the same way, and in every case the new address ends verified; when a concurrent delete removes the new address first, the confirmation fails with `AccountTokenError` and keeps the token. It works on every identifier store, including one that holds a single email per user (#381).
- 41ce19d: **Breaking (HTTP):** account management is JSON:API resources (#205). The endpoints take `application/vnd.api+json` documents and answer JSON:API documents and error documents.
  
  | Before                                         | Now                                                                                                                         |
  | ---------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
  | `POST /change-password`                        | `PATCH /users/me/password` (a `user-passwords` document, id `me`): `204`                                                    |
  | `POST /change-email` · `/change-email/confirm` | `POST /email-changes` (`202`) · `POST /email-changes/redemptions` (the token, `204`)                                        |
  | `POST /delete-user` · `/delete-user/confirm`   | `POST /account-deletions` (`202`) · `POST /account-deletions/redemptions` (the token; `204`, the session cookies cleared)   |
  | `POST /multi-factor/enable`                    | `POST /multi-factor-enrollments`: `201`, the unverified enrolment with `meta.secret`, `meta.totpUri` and `meta.backupCodes` |
  | `POST /multi-factor/confirm`                   | `PATCH /multi-factor-enrollments/current` with the `code`: `200`, `verified: true`                                          |
  | `POST /multi-factor/disable`                   | `DELETE /multi-factor-enrollments/current` with the password in `meta`: `204`                                               |
  | `POST /multi-factor/regenerate-backup-codes`   | `POST /backup-code-sets`: `201`, the codes in `meta.backupCodes`                                                            |
  
  - The confirmation tokens travel in the request body, never in a URL.
  - effect-auth/client: `changePassword`, `changeEmail`, `deleteUser` and `multiFactor` keep their arguments and results and call the new endpoints.
- b1fbf57: **Breaking (HTTP):** the included HTTP API starts speaking JSON:API (#205). The session, identifier and own-profile endpoints are now JSON:API resources, answering `application/vnd.api+json` documents and JSON:API error documents:
  
  | Before                              | Now                                                  |
  | ----------------------------------- | ---------------------------------------------------- |
  | `GET /session`                      | `GET /sessions/current?include=user`                 |
  | `POST /sign-out`                    | `DELETE /sessions/current`                           |
  | `GET /sessions`                     | `GET /sessions` (a collection document)              |
  | `DELETE /sessions/:sessionId`       | `DELETE /sessions/:id`, `id` the listed (hashed) id  |
  | `POST /sessions/revoke-others`      | `DELETE /sessions?filter[current]=false`             |
  | `GET /identifiers`                  | `GET /identifiers` (the identifier's type is `kind`) |
  | `DELETE /identifiers/:identifierId` | `DELETE /identifiers/:id`                            |
  | `PATCH /user`                       | `PATCH /users/me` (a JSON:API update document)       |
  
  - A session is now revoked by the id `GET /sessions` lists (the hash of its token). Before, the endpoint took the raw token, so a listed session other than your own could not be revoked. `SessionService` gains `revokeSessionById(userId, storedSessionId)` for it.
  - A foreign or unknown session or identifier answers `404` (was `400`); removing an account's last identifier answers `403` (was `400`).
  - `PATCH /users/me` accepts only `name` and `image`; a write to the `attributes` bag is refused (`400`, #193).
  - `@thomasfosterau/effect-jsonapi` is an optional peer of effect-auth, needed only by the `./http` subpath. New in `./http`: `Http.Resources` (the resource declarations), `Http.JsonApiErrors` (the error documents), `Http.groupLayers` (every group plus the JSON:API middleware, for serving `AuthApi` from your own `HttpApiBuilder`; compose it in place of `authGroupLayer` + `scimGroupLayer`) and `Http.RemoteSession.fromSessionDocument`.
  - `RemoteSession` reads `GET /sessions/current?include=user`, so an app and its auth service must be on the same release.
  
  effect-auth/client keeps its method signatures and maps the documents onto the same view types. `revokeSession(id)` now takes the id `listSessions()` reports, and an error's `message` is read from a JSON:API error document's `detail`.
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
- c1ba5f6: The last-login-method plugin's constructor is now `LastLoginMethodPlugin`, matching its siblings (`AuditPlugin`, `RateLimitPlugin`, …), instead of a bare `make` (#284). Through the barrel it surfaced as `Auth.Plugins.make` (and `make` from `@thomasfosterau/effect-auth/plugins`), which read as a constructor for the whole plugins cluster. Like the other plugins that take no config, `LastLoginMethodPlugin` is the layer itself rather than a function: replace `Plugins.make()` with `Plugins.LastLoginMethodPlugin`. It still requires `SessionService` and isolates its taps.
- 2484af6: `Http.makeAsync` is the asynchronous counterpart of `Http.make`, for `services` that build asynchronously: a database connection or other `Effect.promise` step, merged layers that yield, or finalizers that do asynchronous work. It takes the same options, waits for the `services` build however it is composed, and resolves to the same `{ handler, dispose }`. The handler serves that one build, and `dispose` releases it. The promise rejects with the errors `make` throws, so the app fails to start: `ClientAddressConfigError`, `RateLimiterConfigError`, or any failure of the `services` build (its error, or for a defect the defect itself). It releases what the build acquired and waits for every finalizer, asynchronous ones included, then rejects; a finalizer that fails is logged as an error. `Http.AuthWebHandler` names the `{ handler, dispose }` pair that both constructors return (#400).
- 90d7a79: `Http.make` takes `strict`, an opt-in for an app that wants `make` to fail at startup whenever it cannot check the `services` build. With `strict: true`, `make` throws `ServicesBuildPendingError` when the `services` build has not finished after `make` has run it synchronously: a build that waits on asynchronous work (a database connection, `Effect.promise`), on a merged layer that yields, on a forked fiber, or, when the build fails, on a finalizer that does asynchronous work. The error's message names `Http.makeAsync`, which waits for such a build. `make` interrupts the build and releases what the build acquired, as far as that runs synchronously, then throws; a finalizer that does asynchronous work, and the whole release of a build in an uninterruptible step that awaits (an `Effect.acquireRelease` acquire), finish after `make` has thrown. When the build fails on its own account, as a step that fails while a finalizer it runs awaits does, `make` logs that failure with `Effect.logError` once the build ends. A build that finishes synchronously is unaffected: `make` throws the startup errors or the build's own failure, or returns the handler. Without the option, `make` returns for an unfinished build, and the startup checks run when the build finishes, failing the handler's build. `Http.makeAsync` ignores the option. `ServicesBuildPendingError` is exported from the package root and as `Http.ServicesBuildPendingError` (#416).
- d767491: Core and effect-auth/saml no longer use the Node `Buffer` global outside the `node:crypto` corral (`password/Password.ts`, `TokenHash.ts`, `Cipher.ts`): encoding goes through `effect/encoding` (`Base64`, `Base64Url`, `Hex`), `TextEncoder` and `Uint8Array`, so these modules don't depend on a Node global in Workers and browsers (#481). Lint now rejects `Buffer` outside that corral and Node-only code.
  
  **Breaking — the OTP primitives use `Uint8Array`, not `Buffer`.** `generateSecret` and `decodeBase32` resolve to a `Uint8Array`, and `encodeBase32`, `generateHotp`, `verifyHotp`, `generateTotp` and `verifyTotp` take one (a `Buffer` is still accepted, since it is a `Uint8Array`).
  
  Decoding is now strict where `Buffer` was lenient: `constantTimeHashEqual` is `false` when either side is not hex (two different non-hex strings used to compare equal); a JWT segment that is not base64url fails as malformed; a session-cache cookie or `Authorization: Basic` value that is not base64 is ignored; a WebAuthn base64url value that does not decode reads as no bytes. effect-auth/saml drops whitespace from a `SAMLResponse` before decoding it, so a line-wrapped one is accepted, and rejects one that is not base64 with "SAMLResponse is not valid base64".
- 7f5206e: A rate limit that cannot run refuses the request or stops the app from starting; it never skips silently (#389).
  
  - **Missing `RateLimiter`.** `Http.make` throws `RateLimiterConfigError` (exported from the package root) when a limit is configured and no `RateLimiter` is in `services`. The limits are `ipRateLimit`, the dynamic client registration limit and the device user-code limit on approve/deny. `make` builds `services` once, synchronously where it can, and the handler reuses that build. When `services` does asynchronous work while building, `make` cannot see the result before it returns: the handler's build fails with the same error instead, and every request rejects with it.
  - **Device user-code limit.** It counts as configured whenever a `DeviceAuthorizationService` is in `services`. `DeviceAuthorizationConfig.allowMissingRateLimiter: true` is the explicit opt-out: approve and deny then run without the limit when no `RateLimiter` is present.
  - **`IPRateLimitPlugin` needs an address source.** `Http.make` throws `ClientAddressConfigError` when the `Hooks` in `services` include `IPRateLimitPlugin` and neither `trustedProxy` nor `allowMissingClientIp: true` is set, because a Web `Request` has no socket address.
  - **Requests that cannot be limited are refused.** `IPRateLimitPlugin` fails a hook with `RateLimitError` (`429` over HTTP) when the request has no client address, including when no `ClientIP` service is in scope, as for a hook run outside an HTTP request. The group layers composed by hand outside `Http.make` (`authGroupLayer`) answer `429` when a configured limit has no `RateLimiter` in scope, or when the registration limit has no client address. Such a request is never let through unlimited and never counted under a bucket shared with other callers.
- e6c3a64: Dynamic client registration is rate limited per client address, keyed on the `ClientIP` that `Http.make` and `Http.makeAsync` resolve from their `trustedProxy`, the one address source every address-keyed limit shares (#388, #398). With registration enabled in the `services`' `OidcProviderService` and neither `trustedProxy` (for example `ClientIP.cloudflare`) nor `allowMissingClientIp: true`, `Http.make` throws `ClientAddressConfigError` at startup and `Http.makeAsync` rejects with it, before any request. `allowMissingClientIp` skips only that check: a registration with no address is refused with `429`, and is never counted under a shared bucket. `mcpProviderPreset` always enables dynamic registration, so an MCP server's handler must set one of the two. `OidcDynamicRegistrationConfig` has no address options of its own, and `OidcProviderService.layer` no longer fails with `ClientAddressConfigError`.
- 39654ad: One authorization model: the policy kernel. RBAC is authoring sugar that compiles into it, and
  there is no separate flat permission-string path. See
  [ADR 0018](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/adr/0018-one-authorization-kernel.md)
  for the decision and the rejected alternative, and
  [the migration guide](https://github.com/thomasfosterau/effect-auth/blob/trunk/docs/guides/authorization-kernel-migration.md)
  for moving code written against the earlier `RoleStore` / `AuthorizationPolicy` design.
  
  **Why.** Only the kernel can be partially evaluated: a read scope needs an unbound resource slot
  and a condition AST to residualise, and `checkPermission(userId, resource, action) => boolean` has
  neither. A rule authored through the flat path could therefore never participate in read
  authorization — a property of its shape, not a gap in its implementation. Two evaluation paths
  also meant two places a security control could live, with no rule saying which one wins.
  
  `Auth.Rbac` is a namespaced root export and a **policy builder**. A
  `{ userRoles, rolePermissions, roleHierarchy }` configuration produces kernel artefacts:
  
  - `Rbac.policies(config)` — one `DeclarativePolicy` per (role, permission) pair, scoped
    `principal in Role::"<role>"` / `action == Action::"<action>"` / `resource is <resource>`.
  - `Rbac.entities(config)` — the principal → role → parent-role entity fragment.
  - `Rbac.model(config)` — the derived `AuthorizationModel` the generated policies validate against.
  - `Rbac.entityResolver(config)` / `Rbac.entityResolverLayer(config)` / `Rbac.layer(config)` — the
    one-call `Authorizer` setup.
  - `Rbac.RbacConfig`, plus `Rbac.roleRef`,
    `Rbac.policyId` and the `RoleEntityType` / `ActionEntityType` / `DefaultPrincipalType` constants.
  
  `{ resource: "*", action: "*" }` compiles to a permit with both slots unscoped. Role inheritance
  is a `Role -> Role` edge resolved by the kernel's cycle-safe `in` check rather than a pre-expanded
  permission set, so an inherited grant is determined by the _parent's_ policy id in the trace.
  
  **`@thomasfosterau/effect-auth/sql`.** The RBAC tables feed the kernel in two halves:
  `makeRbacEntityResolver` / `RbacEntityResolverLayer` project `auth_user_roles` into `Role::`
  parents, and `readRbacPolicies` compiles `auth_role_permissions` into declarative permits via
  `Rbac.policies`. Neither is part of the bundled `Sql.layer` — `EntityResolver` is a slot an
  application composes, not a store to bundle — and `readRbacPolicies` reads once at wiring time
  (put policies behind a `PolicyStore` if tenant edits must apply without a restart).
  
  `Errors.PermissionDeniedError` is exported for application use, but nothing in the library raises
  it; a kernel denial is `Policy.AuthorizationDeniedError`, which carries the full `Decision` trace.
- 624a9b5: Organizations: member deactivation, verified domains, JIT provisioning, invitation resend, and a per-organization default role.
  
  - **Member status.** `Member.status` (`"active" | "inactive"`, absent means active) with
    `deactivateMember` / `reactivateMember` (`member:update`, `POST
    /organization/:organizationId/members/:userId/{deactivate,reactivate}`). An inactive member keeps
    its row, its team memberships and its role — parked in `previousRole` while the row is demoted to
    the organization's default role — and is treated as a non-member by every permission check,
    including the `OrganizationEntities` policy projection. Only an owner may deactivate an owner, and
    the last _active_ owner may not be deactivated or demoted. **Deliberate deviation from WorkOS:**
    application sessions are _not_ revoked, because a session is app-scoped while a membership is
    organization-scoped — signing a user out of every tenant because one deactivated them is the wrong
    default for a multi-tenant app. The new `onMemberDeactivated` config hook is where an app that
    wants WorkOS's behavior calls `invalidateUserSessions`.
  - **Organization domains.** New `OrganizationDomain` record and `OrganizationDomainStore` contract
    (43 store contracts now; `memoryOrganizationDomainStore` included), plus list/add/remove/verify
    endpoints under `/organization/:organizationId/domains`. Domains are globally unique — pending
    claims included, so verification order can never decide which tenant wins — writes need the new
    `domain:manage` permission (granted to `owner` and `admin` in `defaultOrganizationRoles`), and any
    member may list. DNS verification adds no dependency: implement the new `DomainVerifier` contract
    over your own resolver, or claim domains with the `"manual"` strategy and attest them through the
    verify endpoint. The DNS TXT token is generated server-side.
  - **JIT provisioning on SSO sign-in.** Opt-in per organization via `Organization.jitProvisioning`
    (default `false` — silent domain absorption is a consent surprise). After the shared SSO
    provisioning tail resolves the user, a verified email whose domain is a _verified_ claim of a
    JIT-enabled organization adds an active membership with that organization's default role. Failures
    are logged and swallowed: membership is fail-open, authentication never is.
  - **`resendInvitation`.** Same row and id, `expiresAt` pushed out by the configured TTL, delivery
    callback fired again; gated on `invitation:create` like inviting, and refused for unknown,
    accepted, rejected or canceled invitations. `POST /invitations/:invitationId/resend`.
  - **Per-organization default role.** `Organization.defaultRole` (default `"member"`), settable only
    by owners (`role:manage`, `PUT /organization/:organizationId/default-role`) and validated against
    the organization's role set. Used wherever a member is added without an explicit role: `addMember`
    (its `role` argument and the `AddMemberPayload` field are now optional), JIT provisioning, the SCIM
    provisioning path, and SSO first-login provisioning — the `ScimConfig.defaultRole` /
    `SsoConfig.defaultRole` options still win when set.
  
  The client gains `organization.{deactivateMember,reactivateMember,setDefaultRole,resendInvitation,listDomains,addDomain,verifyDomain,removeDomain}`;
  `OrganizationView` now carries `defaultRole` and `jitProvisioning`, and `MemberView` carries `status`
  and `previousRole`.
- ec17f5d: `OwnedAccess.policies` are read policies (#387): each `owned:public`, `owned:owner`, `owned:view-private` and `owned:follower` permit is scoped to `Action::"read"`. Handed to an `Authorizer` alongside write gates, the set allows a user nothing on update or delete, including on a public row. `canView` and `readScope` decide reads only, and they agree with these policies on every read, so the drizzle `ownedListFilter` agreement holds.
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
- c99689b: The `password` cluster no longer exports `PasswordReset`'s raw `make` (#259). Through the barrel it surfaced as `Auth.Password.make` (and `make` from `@thomasfosterau/effect-auth/password`), which reads as the cluster's password hasher but built a `PasswordResetService`. Build the service with `PasswordResetService.layer(config)`, the same public constructor the `email/` and `multifactor/` services use. The rest of the password-reset surface (`PasswordResetService`, `PasswordResetStore`, `PasswordResetUserStore` and the `PasswordResetToken`, `PasswordResetConfig` and `PasswordResetResult` types) is unchanged.
- 3de5d6a: `pbkdf2Hasher` takes an `iterations` option, as `scryptHasher` takes `cost`, and `PasswordHasher.layer` forwards it: `pbkdf2Hasher({ iterations })` and `PasswordHasher.layer({ iterations })`. The default is unchanged at 600,000 iterations (the OWASP figure for PBKDF2-HMAC-SHA256), so existing callers and stored hashes behave exactly as before. The count must be an integer from 1 to 2147483647, Node's limit for `crypto.pbkdf2`. `hash` refuses any other value with a `HashingError` rather than writing a hash `verify` cannot read. `needsRehash` compares stored hashes against the configured count, so a hash made at a lower count is upgraded on the next successful sign-in. `verify` still reads the count from the stored hash, and refuses, before running PBKDF2, a stored count above max(5,000,000, the configured count). Lower counts are for tests and other cases where cost is not the point; keep the default in production (#290).
- a108a36: Add `makeApiKeyStore`/`ApiKeyStoreLayer` and `makeAdminUserStore`/`AdminUserStoreLayer`, closing the two SQL storage gaps blocking the API-key and admin planes.
  
  - **`ApiKeyStore`** backs a new `auth_api_keys` table. Every core field round-trips, including `permissions`/`metadata` (JSON), the refill quota fields, and the optional per-key `rateLimit`; `key_hash` carries a unique index for `getByHash` lookups and, like every other bearer-token column in this schema, is the only form of the key ever persisted.
  - **`AdminUserStore`** reuses `auth_users` (via the same `userQueries` helpers as `EmailPasswordStore`) for `createUser`/`setPasswordHash`, and resolves `listUsers`'s `searchEmail` against each user's earliest `auth_identifiers` email record — matching, sorting, and paginating in memory, mirroring the reference semantics in core's `Admin.test.ts`.
  
  Both are now included in the aggregate `layer` export and `migrate`'s schema statements.
- ef58828: Publish testing fixture as a public entry point at `@thomasfosterau/effect-auth/client/testing`. The fixture provides a fully functional in-memory effect-auth server and cookie-jar fetch for end-to-end testing. This unblocks consumers who previously had to hand-roll their own test harness (see #180).
  
  Also adds `effect` to peerDependencies (range `>=4.0.0-rc.112`) since fixture.ts imports Effect's `Layer` and `Effect` utilities.
- 00aa6e9: `purgeExpiredKV` deletes the magic-link tokens and email OTP records whose `expiresAt` has passed from the `KeyValueStore`-backed stores (`MagicLinkStoreKV`, `EmailOtpStoreKV`, so `layerKV` and `Testing.memoryStores`) and reports how many it deleted from each; a purged magic link also leaves its address's index. A `KeyValueStore` cannot list its keys, so the purge also requires the new `KeyValueStoreKeys` service, whose `list(prefix)` the host implements over its backend (Workers KV `list({ prefix })`, Redis `SCAN`). `layerMemoryKeyValueStore` is an in-memory `KeyValueStore` with that listing over the same map, and `Testing.memoryStores` now runs on it and provides both services, so the purge runs against it. As with effect-auth/sql's `purgeExpired`, the host schedules it; no store deletes these records on its own (#420).
  
  effect-auth/sql's `purgeExpired` now keeps a row whose `expires_at` equals the current time: the services still accept such a code or link, so deleting it changed an outcome.
- 8213f5b: `purgeExpired` deletes the magic-link and email-OTP rows whose expiry has passed and reports how many it deleted from each table. No store deletes them on its own, and the sends that hide whether an account exists write one for any address, so a host schedules this (a cron trigger on Workers, a timer on a long-lived server) to keep the tables bounded. effect-auth/sql exports it over the ambient `SqlClient`; effect-auth-alchemy-cloudflare exports `purgeExpired(db)` over a D1 binding. The schema gains an `expires_at` index on each of the two tables, which `migrate` adds on the next run (#420).
- d2d8163: `RateLimiter.consumeToken` now decides from the count `RateLimitStore.increment` returns instead of a count it read before incrementing, so concurrent requests at the limit no longer all pass, and concurrent first requests in a window no longer overwrite each other's count (#455). It also checks a block before the window, so a `blockDurationMs` longer than `windowMs` is no longer lifted when the window expires.
  
  **Breaking: the `RateLimitStore.increment` contract is now stated and relied on.** It must start a new window (count 1, `resetAt` `ttl` seconds away) when the key has no entry or its window has expired, and return the new count atomically. effect-auth/sql's store and the `KeyValueStore`-backed store already do. A custom store whose `increment` only bumps an existing entry (relying on `consumeToken` to `set` a new window) must be updated, or `consumeToken` never refuses. The client's in-memory testing fixture is updated to match.
  
  **Breaking: `RateLimitError.retryAfter` is now an `effect/Duration`** instead of a bare number, which was seconds from `RateLimiter.make()` but milliseconds from `rateLimiterPersistenceLayer`. Both now report the same `Duration`. Read it with `Duration.toMillis` / `Duration.toSeconds`. The HTTP IP rate limit (`ipRateLimit`) sends it as a `Retry-After` header in whole seconds, rounded up, and keeps the 429 body's `retryAfter` as the same whole seconds.
- 856d6fe: New `readScopeWhere(scope, { columns, sets? })` (#190): renders a core `ReadScope` as a SQL `WHERE` fragment over any relation's columns, so a LIST filters in the database. It is two-valued on NULL columns, keeps named sets as subqueries, narrows when a set's fragment is missing, and lists nothing when a column is missing.
- 8235dad: New `ReadScope` module (ADR-0020, #203): compile a declarative policy set into the rows a principal may read, for a LIST to render as its `WHERE`. `ReadScope.compile(policies, binding, request)` partially evaluates the policies over an unbound row and returns `Exact` with one of three scopes: `AllowAll`, `Deny`, or a `Filter` over a bound-scalar `Predicate` (text, integer, double, boolean, instant). Relationships compile to named sets (`InSet`), never inlined members. A policy the predicate can't express is flagged `Inexact` with its reasons, never approximated. The predicate is two-valued: absence is its own atom, so the kernel's absent-attribute rule survives the move to SQL. `ReadScope.matches` is the single-row form of the same residual, and `ReadScope.withoutSets` narrows a scope whose sets can't be resolved. `Condition.evaluateOperand` is now exported.
- 213497b: `UserStore` holds no credentials: its contract is `get` alone. Sign-in reads and
  writes the password hash through
  `Auth.Email.EmailPasswordStore.getPasswordHash`/`setPasswordHash`, which
  `@thomasfosterau/effect-auth/sql` and `@thomasfosterau/effect-auth-drizzle`
  implement. In `@thomasfosterau/effect-auth-drizzle`, `Requests.getUser` /
  `UserStore.GetUser` batch user reads.
- f5bf843: Rate limits keyed by client address need an address source. A Web `Request` carries no socket address, so `Http.make` with `ipRateLimit` requires `trustedProxy` (for example `ClientIP.cloudflare`), and throws `ClientAddressConfigError` at build without one. An app that sets `trustedProxy` also gets `429` on rate-limited endpoints when a request's trusted header is missing or unusable and so has no socket address, such as service-binding or health-check traffic. The new `allowMissingClientIp: true` option accepts that address-less requests to rate-limited endpoints are refused with `429`. Such a request is never let through unlimited and never counted under a bucket shared with other callers. This includes the dynamic client registration limit on `POST /register`, which refuses it too (#358).
- a517a32: **Security — verifying an address no longer hands the verifier an account whose password someone else chose (#425).** The first time `AuthLifecycleService.verifyEmail` verifies an address (`POST /email-verification/verify`), it clears the account's password and revokes all of its sessions before marking the address verified. Until then no one had proven they own the address, so an attacker could sign up with a victim's address and a password they know, and the victim's later verification (from the attacker's sign-up email, a re-send, or the victim's own recovered sign-up) left the attacker able to sign in. The verifier now sets a password afterwards, with `EmailPasswordService.setPassword` from the session the verification issues (with `autoSignInAfterVerification`, the default) or through a password reset. Verifying an address already verified changes neither.
  
  This applies to every first verification, the account's real owner included: after verifying, a user who signed up with a password has none until they set one, and any session they held before verifying is signed out.
  
  **Breaking — `EmailPasswordStore` gains a required `clearPasswordHash(userId)`**, which removes the user's password so `getPasswordHash` returns `null` (a no-op when there is none). `EmailPasswordService` gains `clearPassword(userId)` over it. effect-auth/sql's `EmailPasswordStore` implements it (`password_hash = NULL`); the effect-auth/client `./testing` server implements it in memory.
  
  **The recovered sign-up acts on the address the `beforeSignUp` hooks returned (#426).** With `antiEnumeration` off, a sign-up for an address held unverified looks the holder up by the address `EmailPasswordService.signUp` found taken, not the raw submitted one, and answers with that address as its `identifier`. `EmailInUseError` carries that address as an optional `email` (never sent over HTTP); `AccountManagementService`'s change-email sets it too.
- 5e1d6ce: **Breaking: `AccountLockedError.retryAfter` and `ResendTooSoonError.retryAfter` are now an `effect/Duration`** instead of a bare number of milliseconds, matching `RateLimitError.retryAfter`. Read them with `Duration.toMillis` / `Duration.toSeconds`. `AccountLockoutPlugin` now also sets `retryAfter` to the time left on the lock, where before it left it unset.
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
- a81a752: Add an ordered role ladder (#188): `Ladder.make([...rungs])` gives a totally ordered set of rungs,
  `rank` (`-1` off the ladder), the one "at least this rung" comparison (`hasAtLeast`, failing closed
  on anonymous and on an off-ladder role), and named capability axes (`ladder.axes({ corpusWrite:
  "contributor", … })`) so moving a capability between rungs is a one-line change. The module imports
  nothing and is also published on its own subpath, `@thomasfosterau/effect-auth/ladder`, so a browser
  bundle can read the ladder for UX gates.
  
  `Policy.roleAtLeast(ladder, axis, options)` (and `Policy.roleAtLeastCondition`) compile an axis into
  an ordinary declarative policy — `principal.role` is one of the rungs at or above the axis — so a
  ladder comparison is storable and model-checkable like any other policy.
  `AuthorizationModel.validatePolicies` now also checks, where a policy pins its principal or resource
  to a declared type with a struct of attributes, that every attribute its condition reads on that
  slot is declared.
- 50a4084: **Breaking:** the package root no longer re-exports the HTTP tier as the `Http` namespace (#205). Importing `@thomasfosterau/effect-auth` for the headless core (sessions, users, stores, the authorization kernel) no longer pulls `effect/http-api` into your module graph; `ModuleGraph.test.ts` now asserts that.
  
  The HTTP tier is unchanged and lives on the `./http` subpath. Migrate by importing it from there:
  
  ```ts
  // before
  import * as Auth from "@thomasfosterau/effect-auth";
  const { handler } = Auth.Http.make({ services });
  
  // after
  import * as Http from "@thomasfosterau/effect-auth/http";
  const { handler } = Http.make({ services });
  ```
  
  `import { Http } from "@thomasfosterau/effect-auth"` becomes `import * as Http from "@thomasfosterau/effect-auth/http"`, and `import type { Http }` becomes `import type * as Http from "@thomasfosterau/effect-auth/http"`. Every name keeps its identity: `Http.ClientAddressConfigError`, `Http.ServicesBuildPendingError` and the rest are the same classes the root exports flat.
  
  `effect-auth/client` now imports its wire types from `@thomasfosterau/effect-auth/http`; its own API is unchanged.
- 36788a7: New `safeRedirect(target, fallback)` (#200): follow a client-supplied post-authentication redirect only when it is a same-origin path. Absolute and protocol-relative URLs, backslash forms, schemes, control characters and a missing target all fall back.
- 408285d: **Security — a pending second-factor challenge accepts at most 5 wrong codes (#496).** `MultiFactorService.verifyTotp` and `verifyBackupCode` used to accept wrong codes against one challenge until it expired, capped only by the HTTP layer's per-address rate limit. Wrong TOTP and backup codes now count against the challenge together, and the attempt that reaches `MultiFactorConfig.maxFailedAttempts` (default 5) deletes it. That attempt, and every later one against the same token, answers as a wrong code does (`MultiFactorError` with the method's "Invalid multi-factor code" / "Invalid backup code" message), so a caller cannot tell a capped challenge from a wrong code. An unknown challenge token now answers the same way, where it used to say "Invalid or expired multi-factor challenge token"; an expired one still says it has expired.
  
  **Breaking — `PendingMultiFactorStore` has a new required member,** `recordFailedAttempt(token): Effect<number, AuthError>`, which counts one wrong code against an existing challenge and resolves to the count so far; `delete` now also drops the count. `PendingMultiFactorStoreKV` keeps the count in the challenge's record (read-modify-write, like the KV store's other counters). New conformance suite: `Testing.pendingMultiFactorStoreConformance`.
  
  effect-auth/sql adds the `auth_pending_multi_factor_attempts` table (`migrate` creates it; a table of its own because SQLite has no idempotent `ADD COLUMN`). `recordFailedAttempt` is one `INSERT … SELECT … ON CONFLICT … DO UPDATE … RETURNING`, and `delete` removes the challenge before its count. effect-auth/client's `./testing` fixture implements the new member.
- a3131b6: The session cookie cache (`cookie.cache`) is treated as the authorization bound it is (#194).
  
  - **`cookie.cache.version`**: a static cache epoch carried in every cookie. A cookie issued under another epoch is rejected and the request falls through to the store, so changing it invalidates every outstanding cache cookie at once. A function of the cached payload can't do this (it would always agree with itself), so it is a string.
  - **Server-only attributes never come from the cookie.** A user holding any of `UserService`'s server-only attributes (`UserServiceConfig.serverOnlyAttributes`, default `["role"]`) is never snapshotted, and a cookie carrying one (for example one issued before this release) is never served. Their requests read the store, so `role` is always current. `UserService` exposes the list as an optional `serverOnlyAttributes` (`DEFAULT_SERVER_ONLY_ATTRIBUTES` when an implementation leaves it unset); `encodeSessionCacheCookie` and `decodeSessionCacheCookie` take it as an optional argument, and `encodeSessionCacheCookie` returns `undefined` for such a user. With the default list, the cache now helps only users who hold no `role`.
  - **`cookie.cache.encrypt: true`** encrypts the payload with AES-256-GCM under a key derived from the cache secret, separate from the HMAC key, so the browser can't read it. The default stays signed-only.
  - The `SessionCookieCache` module docs and `SECURITY.md` spell out the revoked-session and stale-user windows and the "change the version and revoke the sessions" procedure.
- f87095c: Session context is now separable from session resolution, so a runtime that never saw an HTTP
  request can be handed an already-resolved session and run gated code (#185).
  
  `CurrentSession`, `CurrentUser` and `MaybeCurrentSession` move to a new top-level
  `SessionContext` module. They were previously declared inside `http/HttpMiddleware.ts` and
  provided in exactly one place — the middleware's handler wrapper — so the only way to carry a
  session was to be inside an `HttpApi` handler. That does not fit a SvelteKit `hooks.server.ts`
  that resolves the session into `event.locals`, a Worker route that dispatches before the router
  runs, or a test harness whose whole job is "run this effect as this fixture viewer".
  
  New, all additive:
  
  - `SessionContext.authenticatedLayer(resolved)` — provides `CurrentSession`, `CurrentUser`,
    `MaybeCurrentSession` (as `Option.some`) and `CurrentPrincipal` from a `SessionWithUser`.
  - `SessionContext.anonymousLayer` — `MaybeCurrentSession` as `Option.none()`. It deliberately
    provides no `CurrentUser` and no `CurrentPrincipal`: there is no user, and inventing one would
    let gated code type-check against a context that cannot satisfy it.
  - `SessionContext.layer(resolved)` — takes whatever an app edge produced (a `SessionWithUser`, an
    `Option` of one, `null`, `undefined`) and provides the read-path service. It provides
    `MaybeCurrentSession` only, because the richer services are conditional on a session having
    resolved — code given this layer has to handle the anonymous branch.
  - `SessionContext.userLayer(user)` / `userSessionLayer(session, user)`, `SessionContext.principalOf`,
    and the accessors `currentUserOption`, `currentSessionOption`, `isAuthenticated`,
    `requireCurrentUser`, `requireCurrentSession`.
  - `Errors.NotAuthenticatedError` (`NOT_AUTHENTICATED`) — the authentication counterpart to
    `PermissionDeniedError`, raised by the failing accessors so a guard can turn an anonymous
    context into a typed failure without reaching for the HTTP layer's `Unauthorized`.
  
  `AuthMiddleware` now also provides `MaybeCurrentSession` (always `Option.some` there, since it
  only reaches the handler when a session resolved). That is what makes one effect written against
  the read-path service run unchanged under required auth, under `OptionalAuthMiddleware`, and under
  `SessionContext.layer` at a non-HTTP edge.
  
  **Nothing to migrate.** `CurrentUser` keeps its `Types.User` type and its `@effect-auth/CurrentUser`
  tag string; `Http.CurrentSession` / `Http.CurrentUser` / `Http.MaybeCurrentSession` still resolve,
  re-exported from their new home. Widening `AuthMiddleware`'s `provides` only ever removes
  requirements from a handler, so existing handlers are unaffected.
  
  Read-path code should depend on `MaybeCurrentSession` rather than `CurrentUser`: "signed out" is a
  value there (`Option.none()`), so a predicate like "may this viewer see deleted rows?" can answer
  `false` for an anonymous caller instead of failing — which is most of a real read path.
  `requireCurrentUser` is the derived convenience for the gated case, not the other way round.
- 2510ce4: Session resolution at an application's own edge: credential-presence predicates over a raw
  request, a stated fault posture, and one auth-outcome signal (#186).
  
  An app that resolves the session before any effect-auth handler runs — a SvelteKit
  `hooks.server.ts`, a Worker calling an auth service binding — had to answer three questions the
  library gave it no help with, and answered all three by hand.
  
  **Does this request carry a credential at all?** New `SessionResolution.detectCredential` /
  `hasSessionCredential` answer it from a plain `Headers`, a header record, or a cookie jar, with
  no Effect runtime involved. The cookie names they look for come from the new `SessionCookies`
  module, which `http/HttpServer.ts`'s `resolveCookieConfig` now also calls — so the effective
  name, including the computed `__Host-` prefix, has exactly one derivation. Changing `name`,
  `secure` or `hostPrefix` cannot desynchronise an app's fast-path predicate from what the
  middleware reads, because there is nothing left to keep in sync. `extractApiKey` and
  `extractSessionToken` back both the predicate and the credential read, so a gate and the thing
  behind it cannot disagree about what a credential is.
  
  **What happens when resolution faults?** `SessionResolution.resolve` fails closed;
  `resolveFailOpen` degrades the request to anonymous and reports it. Neither is a default.
  `resolveFailOpen` takes a _mandatory_ `onDegraded` callback — fail-open's failure mode is
  silence, and there is deliberately no overload that omits it. It catches defects as well as
  typed failures, since an unreachable binding usually arrives as a thrown `TypeError`.
  `docs/ARCHITECTURE.md` ("Fail-open vs fail-closed session resolution") states the precondition that makes fail-open safe (anonymous must be the
  lower-privilege outcome) and the shapes where it is an escalation instead.
  
  **What just happened?** One `AuthOutcome` — `skipped` | `resolved` | `anonymous` | `degraded` —
  derived in one place and reported by the resolver itself, on a new
  `effect_auth_session_resolutions_total` counter and as an `auth.outcome` attribute on the
  `effect-auth.resolve-session` span. Callers do not derive it and do not wire it up. The four
  states stay distinct: `anonymous` paid the round trip that `skipped` did not, so folding them
  corrupts the duration bucket, and `degraded` means something broke rather than that nobody was
  signed in.
- 45e863a: Sign-up can answer without disclosing whether an address is registered, and delivery sends run off the response path.
  
  - `EmailPasswordConfig.antiEnumeration` (default `false`): a sign-up for an
    address another user holds answers like a fresh one rather than with
    `EmailInUseError`. It hashes the submitted password (so the two branches
    cost comparable work) and answers with the same no-session result shape a
    fresh sign-up gets, built only from the caller's own input, never the real
    account's data. With the flag set, a fresh sign-up gets no immediate
    session either, so neither branch sets a cookie. With it unset, a duplicate
    fails with `EmailInUseError`.
  - Each callback from `emailCallbacks`/`smsCallbacks` in `Delivery.ts`
    dispatches `sender.send` on a detached fiber, so a flow that sends mail or
    SMS on only one of its branches (like sign-up's fresh-registration branch)
    does not reveal that branch through response timing. A failed send never
    fails the flow that triggered it; it is logged and counted in
    `effect_auth_delivery_sends_total`.
- 03a3219: Auth as a separate service is now a supported deployment: a remote session-resolution client
  and a documented `Set-Cookie` relay (#187).
  
  `Http.make` mounted in its own internal service — reached over a Cloudflare service binding, a
  private container, an in-process handler under test — needs two things a typed client cannot
  give. Both are new in `Http.RemoteSession`.
  
  **A transport that is not `globalThis.fetch`.** `layerFetcher(binding)` builds an `HttpClient`
  from any fetch-alike, so `Http.client(baseUrl)` works unchanged over a service binding. The
  typed contract already classifies status codes into tagged failures, which replaces the
  hand-written "POST to an auth route and map the status" service this topology otherwise grows.
  
  **A channel for `Set-Cookie`.** `make({ fetcher })` returns a client with `read` (resolve the
  session, returning the `Set-Cookie` lines to replay) and `relay` (forward a session-mutating
  request and return the upstream response verbatim — status, body and `Set-Cookie` intact).
  `resolveAtEdge` / `resolveAtEdgeFailOpen` compose that with #186's credential skip, fault
  posture and `AuthOutcome`, so a cookieless request never reaches the binding and an
  unreachable one degrades loudly rather than 500ing every route.
  
  Three rules the library now owns rather than each app rediscovering:
  
  - **Header forwarding is an allow-list.** `content-type` and `content-length` are not on it.
    Forwarding an inbound request's content headers onto a bodyless `GET` makes a router believe
    the request has a body, at which point its content-type allow-list rejects the app's own
    dispatch type with 415 — the session fails to resolve, the request degrades to anonymous, and
    every gated route answers 401. An allow-list makes that unreachable rather than something you
    remember to strip.
  - **Session _reads_ need the relay too.** With the signed cookie cache on, a read refreshes it
    via `Set-Cookie`; drop that and the cache stops refreshing after its first window, silently.
  - **Never relay a cookie to a machine caller.** `Set-Cookie` is dropped unless the inbound
    request carried a browser session cookie and no machine credential — the mixed cookie+key case
    and the bearer-only native client included. `relayResponse` applies the same rule to a
    hand-rolled relay.
  
  `SessionResolution.resolveWith` / `resolveWithFailOpen` generalise the `resolve` pair over a
  payload that carries more than the session, so the remote resolver threads its cookies through
  the one outcome derivation instead of calling the transport twice.
  
  New guide: `docs/guides/split-auth-service.md` — when to split and when to just mount
  `Http.make` in the app, the transport, the fault posture, the relay, and the CSRF implication
  of a server-to-server hop (effect-auth's trusted-origin guard allows a request with no `Origin`,
  so a binding need not synthesise one — but the forwarded browser origin must be in the auth
  service's `trustedOrigins`).
- ca3abfb: Every SQL `createUser` seam (`EmailPasswordStore`, `OAuthUserStore`, `MagicLinkUserStore`, `EmailOtpUserStore` and `AdminUserStore`) resolves to core's `CreateUserResult`, `{ user, created: true }`: each is a plain `INSERT` with a fresh id, so every success is a new user (#406).
- 9ff7ded: The SQL `IdentifierStore` implements `replace`: it inserts the new identifier and deletes the old one inside `sql.withTransaction`, so a value another user holds is refused by the `(type, value)` unique index and the transaction rolls back with the old identifier in place. The release is a `DELETE … RETURNING` guarded on the old identifier's id, user, type and value: when it deletes nothing, the new identifier is deleted again and `replace` resolves to `null`, so of two concurrent replaces of the same identifier one succeeds (at PostgreSQL's default READ COMMITTED isolation; at stricter levels the losing call fails with a serialization error, surfaced as `AuthError`). On Cloudflare D1 (`@thomasfosterau/effect-auth-alchemy-cloudflare`), which has no transactions, the two statements autocommit in the same order, so a failure between them leaves the user holding both identifiers, never neither, and confirming an email change again releases the old one; the losing call of two concurrent replaces deletes its new identifier in a statement of its own, so a failure before it leaves the user holding both new identifiers (#381).
- f7bafc0: System principals get a Guard gate and an audit event (#362, following ADR-0019).
  
  - **`Guard.requireSystem({ action, resource })`** admits the `CurrentPrincipal` when it is a system principal (`System::"<name>"`) that the `Authorizer` in context grants the action on the resource, and yields its `EntityRef`. It fails with `Unauthorized` when there is no current principal or it is not a system principal, and with `Forbidden` when no policy grants it. The decision is the `Authorizer`'s, so it is logged as `authorization.decision` with the job's name. The viewer gates (`requireUser`, `requireRoleAtLeast`, `requireOwnerOrRole`) are unchanged and stay user-only; the `Guard` module docs show both composed for an operation either may perform.
  - **`Hooks.afterWrite`**, a new tap carrying a `WriteEvent` (`{ principal, action, resource }`), which the application fires with the new **`recordWrite(event)`** after a write commits. **`AuditPlugin`** logs it as `auth.write` with the acting principal (`User::"<id>"` or `System::"<name>"`), whether it is a system principal, the action and the resource. A `Hooks` implementation written out in full (rather than through `makePlugin` or `Hooks.Default`) needs the new `afterWrite` member.
- c092987: Add system principals: a reserved `System::"<name>"` entity for background jobs, cron handlers and pipeline steps, denied everything by default and allowed exactly what an explicit grant names (#192).
  
  - `System.provide(name)` and `System.layer(name)` provide `Authorizer.CurrentPrincipal` as the named system principal, with no session or user.
  - `System.grant(name, { id, action, resource, when? })` builds the grant: a permit scoped to that principal, naming one action and one resource scope. `System.declaration` is the model entry grants validate against.
  - `System.ref`, `System.isSystem` and `System.entityType` construct and recognise the reserved type.
  - The policy kernel keeps system principals default-deny under every policy set (#377): a permit reaches a system principal only when its principal scope names the `System` type (`System.grant`, `Policy.eq(System.ref(…))`, `Policy.isType("System")`). Unscoped permits (`Policy.permit` with no principal, `Policy.permission`, including `{ action: "*", resource: "*" }`, `Policy.action`, `Policy.roleAtLeast`, the `OwnedAccess` policies), role permits and `Policy.custom` permits never match one. Forbids bind system principals like any other principal.
  - Role assignment is for users: `Rbac.entities`, `Rbac.model` and `Rbac.layer` refuse `"System"` as the principal type.
  - `Guard.make` refuses `"System"` as a viewer's principal type, and its rung and owner policies are scoped to the viewer's principal type.
  - `Authorizer` and `protectedField` log every decision about a system principal, allows at info and denials at warning, with the principal's name and the determining policy ids. A denial's error message names the principal.
- ef0207d: `@thomasfosterau/effect-auth/testing` adds fixture users with UUID ids: `fixtureUsers()` (an admin, a member and a second member, with fixed v4 UUIDs in `fixtureUserIds`) and `fixtureUser()` (one user, a fresh random UUID by default). Ids, roles (`attributes.role`) and timestamps are overridable.
- bfa558e: `@thomasfosterau/effect-auth/testing` adds guard-negative helpers: `expectGuarded` asserts in one call that an operation refuses an anonymous viewer and a viewer one rung too low (`Unauthorized` / `Forbidden` for a write, the app's not-found for a read), admits its minimum rung, and admits the owner. `expectRefusesAnonymous`, `expectRefusesBelow` and `expectAllowsOwner` check one case each. A failure is a `GuardExpectationError` listing every mismatched case.
- 3875062: `@thomasfosterau/effect-auth/testing` adds in-memory reference stores. `memoryStores` is one layer with sessions, users, identifiers, TOTP and OTP second factors, trusted devices, JWT keys, OAuth accounts and users, the four OIDC provider stores, and the `KeyValueStore`-backed token stores. Each store is also exported on its own as `memoryXStore()`. With them, a test or demo builds `SessionService`, `EmailPasswordService`, `MultiFactorService`, `OAuthService`, `JwtService` and `OidcProviderService` without a database. The JSDoc examples for `aes256GcmCipher`, `mcpProviderPreset`, `TrustedDeviceWithMultiFactorGateLayer`, `MultiFactorGateLayer`, `OtpSecondFactorGateLayer` and `TrustedDeviceWithOtpSecondFactorGateLayer` now build their layers over these stores and run.
- 1031ed5: Add the `@thomasfosterau/effect-auth/testing` subpath with `runAs` / `runAsViewer` (and their `layerAs` / `viewerLayerAs` layers): run an Effect as a fixture principal, signed in or anonymous, in one call. Signed in, the effect gets the session context the required-auth middleware provides; `runAsViewer` also provides the app's own viewer service through `SessionContext.viewerLayer`.
- 5ab2078: `@thomasfosterau/effect-auth/testing` adds store-contract conformance suites for bring-your-own stores: `sessionStoreConformance`, `userStoreConformance`, `identifierStoreConformance` and `apiKeyStoreConformance`. Each suite is a list of cases, and each case is an `Effect` that fails with `ConformanceError` when the store departs from its contract. The suites import no test runner; register the cases with your own (see `docs/guides/byo-stores.md` §7).
- 9b1fe6f: Add zero-IO guards over an already-resolved viewer (#189). `Guard.make({ ladder, viewer })` builds,
  for one ladder and one application-declared viewer service (`Option<AppUser>`, where
  `AppUser extends { id: string; role: string }`):
  
  - gates that yield the viewer or fail — `requireUser` (`Unauthorized`), `requireRoleAtLeast(axis)`
    and `requireOwnerOrRole(ownerId, axis)` (`Unauthorized | Forbidden`);
  - never-failing predicates that treat anonymous as `false` — `isSignedIn`, `hasRoleAtLeast`,
    `isOwnerOrRole` — for read paths, where a `false` becomes a 404, never a 403;
  - capability hooks — `roleCapabilities(axis)` and `ownedCapabilities(axis, ownerOf)` — that restate a
    write gate as `meta.canEdit` / `canDelete`;
  - `policies.roleAtLeast` / `policies.ownerOrRole`: the declarative policies the gates decide.
  
  Every decision is `Policy.decidePure` over a slice built from facts the caller already holds, so the
  gates need no `EntityResolver` or `Authorizer`, and a gate cannot disagree with a stored policy built
  from the same axis.
  
  `Unauthorized` and `Forbidden` are now defined in the core (and exported from the root); the HTTP
  tier's `Http` error schemas re-export the same classes, so a guard's failure encodes at the edge
  without translation.
  
  `SessionContext.viewerLayer(tag, user)` and `SessionContext.viewerFromSession(tag, project)` provide
  an application's viewer service; `SessionContext.withRole(attribute)` projects the library's
  `SessionWithUser` into a viewer whose rung is read from `user.attributes`.

### Patch Changes

- 84c9180: `AdminService.createUser` normalises each of `AdminCreateUserInput.identifiers` for its type before claiming it, as it already did the primary email (#408): an email or username is trimmed and lower-cased, and a phone number goes through the new `AdminConfig.normalizePhoneNumber` (default: trim only, as `PhoneOtpConfig.normalizePhoneNumber`'s default; pass the same function to both). An extra address such as `Alice@Example.com ` is now stored as `alice@example.com`, so it collides with that address held by another user and sign-in by it finds it. A failing phone normaliser fails `createUser` before anything is written.
- 8ebcb4a: With `antiEnumeration: true`, `POST /sign-up` answers an email and password sign-up for an address another user holds as it answers a fresh one (#414), with the same id shape when the store's ids are random UUIDs or it implements `newUserId`: a `200` with the same headers and no `Set-Cookie`, and a `user` with the same fields, whose `email` is the submitted address, trimmed and lower-cased, with `emailVerified: false`. Response timing can differ between the two; the `EmailPasswordConfig.antiEnumeration` docs say how. The sign-up response takes `email` from the address submitted with the sign-up, which `AuthLifecycleResult` carries as `identifier`.
  
  The stand-in user in that answer has one timestamp for both `createdAt` and `updatedAt`. Its id is a random UUID, or comes from the optional `EmailPasswordStore.newUserId` seam, so a store whose ids have another shape can give the stand-in an id of that shape.
  
  `UsernameService.signUp` claims no username for the stand-in, so a sign-up with a held address cannot squat a username. It fails with `UsernameError` when someone holds the username by then, as the claim does. The `EmailPasswordConfig.antiEnumeration` docs list what the two answers share and what tells them apart.
- a1b01ae: With `EmailPasswordConfig.antiEnumeration` and email verification on, `AuthLifecycleService.signUp` stores a verification record, runs the `beforeCreateVerification` and `afterCreateVerification` hooks and sends a verification link only for a fresh sign-up (#422). A sign-up for an address another user holds is answered by a stand-in user that no row backs, so it gets none of these: the address's holder is never sent a link that can't verify.
  
  The optional `AuthLifecycleConfig.sendExistingAccountNotice` sends that holder a notice that someone tried to sign up with the address, so each of the two answers makes one send. `emailCallbacks(...).sendExistingAccountNotice` derives it from an `EmailSender`, under the `"existing-account"` delivery purpose, off the response path like the other derived callbacks. A failed notice fails the sign-up with the same `EmailVerificationError` a failed verification send does. Without the option, such a sign-up sends nothing.
- b9a8437: With `antiEnumeration: true`, email and password sign-up answers an address found taken at the insert (a lost race, or a store whose `createUser` reports `created: false`) exactly as it answers one the pre-check finds taken: it hashes the submitted password and returns the same no-session result, so neither the response nor its timing tells an existing account apart (#410).
  
  `CreateUserResult` and every `createUser` seam's docs state that a writer leaves an existing user's row unmodified: a plain `INSERT` that lets the unique index fail, or `ON CONFLICT DO NOTHING` followed by a select, and never `ON CONFLICT DO UPDATE`. effect-auth-drizzle's `SingleTableIdentifierStore` docs and README say the same for `onConflictDoNothing` and `onConflictDoUpdate`, and the README's writers return the user's `name`.
- b2e7fd4: `makeAuthorizationMiddleware` results can now be attached with `HttpApiEndpoint.middleware(...)` and `HttpApiGroup.middleware(...)`, which rejected them with a type error. The factory's return type named the class value rather than its instance; it now uses the instance type, the same shape `AuthMiddleware` has. Runtime behaviour is unchanged. The `.layer` property is now typed as providing that instance type, which is what an attached endpoint requires; two types are newly exported, `AuthorizationMiddlewareConfig` and `AuthorizationMiddlewareInstance` (#313).
- bbb24fe: TSDoc for `makeAuthorizationMiddleware` gives the runtime key of a guard: `@effect-auth/AuthorizationMiddleware/<name>#<n>`, where `<n>` counts factory calls. The type-level key is the bare name, so the two differ.
- ca3abfb: The `./testing` in-memory server's `createUser` seams resolve to core's `CreateUserResult`, `{ user, created: true }`, since each call inserts a new user (#406). No change to the fixture's own API.
- 7f5206e: The `./testing` in-memory server's feature set (`features: true`) includes an in-memory `RateLimiter`, because the core requires one for device authorization (`Http.make` throws `RateLimiterConfigError` without it, #389). Device approve and deny on the fixture are therefore rate limited as in production: 5 attempts per user code per 15 minutes, then `429`. No API change.
- 20cde53: `identifierStoreConformance` works from each identifier as the store reports it rather than the record it handed in. A store that keeps one email on the user's own row reports the user's id as the identifier's id, which the contract allows; the suite used to fail such a store's `setVerified`, `delete` and `replace` cases. It now also checks that `getByValue` reports the same id `create` returned.
- 048e031: Documentation only: the JSDoc `@example` blocks now type-check, so `vp run docs` (the API reference generator) passes and CI runs it. No runtime change.
- 69b1d18: Doc comments only: the `Ladder.make` and `Hooks` class examples now run under docgen. The `Ladder` example moved from the module comment (which docgen does not read) onto `make`, and the `Hooks.tap` example moved from the `static readonly` member (which docgen does not extract) onto the `Hooks` class. Both assert their results. The `.d.ts` changes are those doc comments.
- 6d6bf02: Doc comments only: the `@example` blocks now run under docgen (`runExamples`), so each one is a standalone program with in-memory stores and inline config, and it fails if its assertions do not hold. The `.d.ts` changes are the rewritten examples.
- 61847b0: Every exported symbol has a doc-comment summary that shows in editor hovers: the core's service classes (with the stores each one requires), configs and results, the `Condition` and `Policy` scope constructors, the `Observability` record helpers, the HTTP list views and error schemas, the SQL stores and their layers, drizzle's row types and every `databaseLayer` overload, and `AuthClientOptions`. `hashToken` carries its own doc comment, and the client module overview opens with its summary rather than a tag line.
  
  Doc comments on `SessionResolution.resolveFailOpen` and `resolveAtEdgeFailOpen` (`http/RemoteSession.ts`) point at `docs/ARCHITECTURE.md` for the fail-open precondition.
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
- 03bdfea: Email change claims the new address first and releases the previous address after the claim succeeds. A failed claim, whether another account took the address or the identifier store failed, leaves the user's previous address in place and verified, and the confirm token is not consumed (#364).
- 42d0f03: Drop the remaining Node `Buffer` uses in the OAuth module and the SQL stores, in favour of `effect/encoding`, `Schema`'s base64 codecs and `TextEncoder`, so they no longer rely on a Node global in Workers and browsers. `RenderedEmail.html` and `.text` in effect-auth-resend are now `?: string | undefined`, so a renderer can forward an optional value under `exactOptionalPropertyTypes`.
- 5ab2078: `IdentifierStoreKV.create` refuses a `(type, value)` another identifier already holds with `AuthError`, as the `IdentifierStore` contract requires and as `claimIdentifier` expects. It used to overwrite the lookup key, which moved the address to the new record. The check is a read before the write, so two concurrent creates can still both succeed on a `KeyValueStore`.
- 78dac5f: Widen the optional option fields to `?: T | undefined` so callers under `exactOptionalPropertyTypes` can forward their own optional values: `AuthClientOptions` (`fetch`, `headers`, `refresh`) and `RefreshOptions` (`intervalMs`, `onFocus`, `crossTab`) in the client, and the `render` / `baseUrl` / `fetch` fields of `ResendEmailSenderConfig` and `TwilioSmsSenderConfig`.
- 78dac5f: Correct the `layer` doc comment: core's `KeyValueStore`-backed layers do not cover the stores this package lacks (one-time token, trusted device, phone OTP, organization, OIDC, SSO, device authorization), so implement those yourself until they land here.
- e03530e: `jwtServiceConfig` (and so `JwtService.layerFromEnv`) now validates `JWT_ALGORITHM`. An unset variable still selects the default algorithm, but a value other than `ES256` or `EdDSA` fails the config with a `ConfigError`. Previously any value was cast through unchecked, and a read failure was swallowed into "unset" (#443).
- 4c70cd2: The `./ladder` module's overview now lives on the `Ladder` interface's doc comment, which comes first in the module, so the API reference shows it on the module page and on `Ladder` instead of `RungHolder`'s one-line description (#349).
- 02df078: Publish from the library tooling standard (#222). Every package now takes its dependency versions
  from the workspace's strict pnpm catalog and its published peer ranges from `catalog:peers`, so the
  ranges consumers see are declared once; the published ranges themselves are unchanged. Releases are
  published by `pnpm publish` through npm OIDC trusted publishing (provenance is left to npm, never forced). The packages' `build` / `test` / `typecheck` scripts moved into Vite+ tasks
  (`build`, `test:unit`, `check`), so the published manifests no longer carry them.
- 4e6293b: Type-only tidying from the lint paydown (#503); no runtime change. Optional parameters no longer repeat `| undefined` (which an optional parameter already admits): `EmailVerificationService.createVerification` / `resendVerification`'s `options` and `Testing.sessionFor`'s `overrides`. Callers are unaffected.
- 6bee50c: `Http.make` runs the `services` build until it finishes, and no further. A fiber the build forks with `Effect.forkChild` is interrupted when the layer that forks it finishes building. Under `Layer.merge` or `Layer.mergeAll` that is the merged layer's own build, which can end ahead of the whole `services` build, so a fiber that has not started by then never runs. A fiber forked into the layer's scope (`Effect.forkScoped`) keeps running under the default scheduler after `make` returns, and stops on `dispose`; a fiber forked with `Effect.forkDetach` keeps running, and `dispose` does not stop it. Any failure of a `services` build that finishes while `make` runs makes `make` throw, so the app fails to start: the failure's error, or for a defect the defect itself, as `Effect.runSync` throws. An example is the OIDC layer's `ClientAddressConfigError` for dynamic registration with no address source. `make` releases what the build acquired, then throws: a finalizer that does asynchronous work finishes after `make` has thrown, and a finalizer that fails is logged as an error. A `services` build that waits on asynchronous work, on a merged layer that yields or runs past Effect's per-slice operation budget, or, when it fails, on a finalizer that does asynchronous work, finishes after `make` returns. Its failure then fails the handler's build instead, and every request rejects with it; `Http.makeAsync` rejects at startup for those builds (#402). The startup errors and the release log name both `Http.make` and `Http.makeAsync`.
- f4f6606: Tighten the empty encryption-secret check introduced with the rc.118 move (#252).
  
  - A secret that is present but **whitespace-only** (for example `"   "` or a lone newline) now fails `jwtServiceConfig`, `oauthServiceOptionsConfig` and `multiFactorConfig` at startup with the same "set but empty" `ConfigError` as `""`. A secret with surrounding spaces but non-space content is still accepted, unchanged and untrimmed. An unset variable still leaves encryption off.
  - Fix a false "set but empty" when the secret is unset but variables whose names extend it with numeric suffixes (`TWO_FACTOR_ENCRYPT_SECRET_0`, `_1`) are set; they are now treated as sharing the prefix.
- 373bb87: Email OTP and phone OTP verification answer an address with and without an account alike where `send` hides which addresses have one: sign-in with `disableSignUp`, and email OTP `forget-password` (#417).
  
  - In those configurations, every code that fails verification answers `Invalid or expired OTP`, whether the code is wrong, has expired or has reached `maxAttempts`, so `/sign-in/email-otp` and `/sign-in/phone-otp` return the same 400 body for every address. The reason is recorded on the `signIn` / `check` span as `auth.otp.failure`. Everywhere else, an expired code answers `OTP has expired` and the attempt limit answers `Too many attempts`.
  - In the same configurations, and in magic-link sign-in with `disableSignUp`, `send` stores an undelivered marker record for an address with no account whether or not `resendCooldown` is set, so a known and an unknown address get the same store work. An OTP marker expires and counts attempts exactly as a code's record does, and no code redeems it.
- 504ae0d: Export the `EmailAddress`, `Attributes` (from the HTTP schemas) and `ApiKeyRateLimit` types alongside their schemas. effect-auth/sql mints row ids with `globalThis.crypto.randomUUID()` instead of importing `node:crypto`.
- 1d47091: `pbkdf2Hasher().verify` now refuses a stored iteration count above a cap before running PBKDF2, as `scryptHasher` already does for N, r and p. A crafted `pbkdf2-sha256$<iterations>$…` hash could previously make `verify` run PBKDF2 at up to Node's 2³¹−1 (about 3,500 times the 600,000 default, minutes of CPU per attempt); exploiting it needs write access to the password-hash store. The refusal is a `HashingError` ("Invalid hash parameters: …"), and `needsRehash` returns true for such a hash.
  
  The cap is max(5,000,000, the configured `iterations`), so the hasher's own hashes always verify, including at a configured count above 5,000,000. A non-finite, fractional or out-of-range `iterations` option does not raise the cap. A hash written at more than 5,000,000 iterations verifies only on a hasher configured at that count or higher, so lowering `iterations` below such a count makes those hashes unverifiable (#328).
- 624f356: Metric counter names follow the Prometheus naming rule (`[a-zA-Z_:][a-zA-Z0-9_:]*`), using underscores only: `effect_auth_sign_in_total`, `effect_auth_sign_up_total`, `effect_auth_sessions_created_total`, `effect_auth_sessions_validated_total`, `effect_auth_sessions_invalidated_total`, `effect_auth_session_resolutions_total`, `effect_auth_token_verifications_total`, `effect_auth_rate_limit_hits_total`, `effect_auth_multi_factor_challenges_total`, `effect_auth_multi_factor_verifications_total`, `effect_auth_oauth_callbacks_total`, `effect_auth_oauth_refreshes_total`, `effect_auth_webauthn_registrations_total`, `effect_auth_webauthn_authentications_total`, `effect_auth_oidc_token_requests_total` and `effect_auth_delivery_sends_total`.
  
  OpenTelemetry span names use dotted notation and are exported as constants in `Observability.spanNames`.
- 5a48055: Services, stores and the HTTP handlers read the current time from Effect's `Clock` (`Clock.currentTimeMillis`, `DateTime.now`, `DateTime.nowAsDate`) instead of `Date.now()` / `new Date()` (#443). Under the default clock nothing changes; under `TestClock` (or any custom `Clock` layer) token, OTP, session, invitation, rate-limit and JWT expiry, `createdAt` / `updatedAt` / `verifiedAt` stamps, the SAML subject-confirmation window and the in-memory stores in `@thomasfosterau/effect-auth/testing` all follow that clock. `generateTotp` reads the time when its effect runs, not when it is built.
- 89749b6: With `antiEnumeration` off, `AuthLifecycleService.signUp` answers a sign-up for an address another user holds unverified with no session, `needsEmailVerification: true` and a stand-in user built only from the caller's input (#421): a random UUID for its `id`, the submitted `name` and `attributes`, no `image`, and one timestamp for both `createdAt` and `updatedAt`. The holder's id, profile and timestamps stay out of the response, both from `signUp` and from `POST /sign-up`. When `sendOnSignUp` is set, the holder's verification is re-issued to the address. An address held verified fails with `EmailInUseError` (`409` over HTTP). The `AuthLifecycleResult.identifier` docs describe each answer.
- 5ab875a: The package manifest sets `repository.directory`, as the other effect-auth packages already do, so npm resolves the README's relative links against the package's own directory rather than the repository root, and they no longer 404 on npmjs.com (#265).
- 8fce539: `resendCooldown` answers a known and an unknown address alike in the passwordless flows that hide whether an account exists: magic-link, email OTP and phone OTP sign-in with `disableSignUp`, and email OTP `forget-password` (#415). A request for an address with no account stores an undelivered record as its cooldown marker, so a repeat within the window fails with `ResendTooSoonError` (HTTP 429, the same body and headers) exactly as it does for an account holder. The marker is never sent and can't be redeemed: a magic-link marker is a random 32-byte token, and an OTP marker holds the hash of a random 32-byte secret rather than of a code, so no code matches it. Every OTP send draws both the code and the marker secret, so the random work is the same for a known and an unknown address. If an address gains an account within the window, the marker delays its first send by up to the cooldown.
- 68e339a: scrypt hashing and verifying no longer fail when `p + 2 > N` (for example a stored hash with N = 4, p = 8): `maxmem` is now `128 * r * (N + p + 2)`, the memory OpenSSL's scrypt needs.
- 2ba63b6: scrypt `verify` now checks the N, r and p it reads from a stored hash before it runs the KDF, and refuses a set outside the limits with a `HashingError` rather than a defect or a boolean. N must be a power of two with 2 ≤ N ≤ max(2^20, the configured cost). r must be an integer from 1 to max(32, the configured block size), and p an integer from 1 to max(16, the configured parallelization). The memory a derivation needs, `128 * r * (N + p + 2)`, must not exceed max(256 MiB, the memory the configured parameters need), so the hasher's own hashes always verify while a crafted hash cannot request gigabytes. A synchronous throw from Node's `crypto.scrypt` is now also a `HashingError`. `needsRehash` returns true for a hash `verify` would refuse, and for one whose r or p is below the configured value, as it already did for N. `hash` now applies the same checks to the configured cost, block size and parallelization, and fails with a `HashingError` for a configuration its own `verify` would refuse (for example `blockSize: 0`, which Node accepts), instead of writing a hash that can never verify. A non-finite configured value cannot lift the caps.
- fed9d0c: Doc comments name `@thomasfosterau/effect-auth-svelte` as the one framework binding: the React, Vue and Solid bindings were removed before their first release. No API change.
- cbeda0d: Document the supported dialects. `@thomasfosterau/effect-auth/sql` supports SQLite, Cloudflare D1 and PostgreSQL. MySQL is not supported: its upserts and counters use `ON CONFLICT`, which MySQL lacks, so MySQL users should take `@thomasfosterau/effect-auth-drizzle`'s MySQL tables (#260). `@thomasfosterau/effect-auth-alchemy-cloudflare`'s module docs say the sql DDL is valid on SQLite, D1 and PostgreSQL, not MySQL.
- 8f78034: Fix `rateLimit.increment` and `accountLockout.registerAttempt` on PostgreSQL. Their `ON CONFLICT … DO UPDATE SET` right-hand sides now qualify the target table's columns, which PostgreSQL rejected as ambiguous (`column reference "reset_at" is ambiguous`). SQLite behaviour is unchanged. The store suite now also runs over PostgreSQL (PGlite), and the README, module docs and TSDoc list PostgreSQL as a supported dialect.
