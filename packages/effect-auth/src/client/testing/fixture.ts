/**
 * Test-only fixture: a fully functional in-memory effect-auth server (the
 * real `Http.make` handler over in-memory stores) plus a cookie-jar `fetch`
 * so the browser-oriented client can be exercised end to end in-process.
 *
 * Published as the `./client/testing` entry point
 * (`@thomasfosterau/effect-auth/client/testing`), which the root barrel never
 * re-exports.
 */
import * as Auth from "../../index.ts";
import * as Http from "../../http/index.ts";
import { testRootSecretLayer } from "../../testing/RootSecret.ts";
import {
  memoryApiKeyStore,
  memoryChallengeStore,
  memoryClientCertificateStore,
  memoryCredentialStore,
  memoryDeviceAuthorizationStore,
  memoryPhoneOtpStore,
  memoryRateLimitStore,
  memorySessionStore,
  memoryUserUpdates,
  memoryMultiFactorStore,
  memoryOAuthAccountStore,
  memoryJwtKeyStore,
  memoryOidcClientStore,
  memoryOidcCodeStore,
  memoryOidcConsentStore,
  memoryOidcTokenStore,
} from "../../testing/MemoryStores.ts";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as MutableHashSet from "effect/MutableHashSet";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { FetchHttpClient } from "effect/http";
import * as KeyValueStore from "effect/persistence/KeyValueStore";

const HOUR = 60 * 60 * 1000;

// A low PBKDF2 count keeps the suite fast while exercising real hashing.
const hasher = Auth.Password.pbkdf2Hasher({ iterations: 1000 });

/**
 * Which optional modules the fixture's server mounts. Everything is off by
 * default so the base fixture keeps answering 404 for unconfigured features
 * (the shape most tests assert against).
 */

/** Remove `key` from `map` and return what it held: a single-use `consume`. */
const take = <A>(map: MutableHashMap.MutableHashMap<string, A>, key: string): Option.Option<A> => {
  const found = MutableHashMap.get(map, key);
  if (Option.isSome(found)) MutableHashMap.remove(map, key);
  return found;
};

/** The device client `features` registers: what `device.code` names as its `clientId`. */
export const FIXTURE_DEVICE_CLIENT = {
  id: "fixture-device",
  name: "Fixture device",
  scopes: ["read", "write"],
} as const satisfies Auth.DeviceAuthorization.DeviceClient;

export interface ServerFixtureOptions {
  /**
   * Mount the optional auth features: username + anonymous sign-in,
   * multi-factor (with the sign-in gate), account management
   * (change-email / delete-user), phone OTP and device authorization.
   *
   * Device authorization registers one client, {@link FIXTURE_DEVICE_CLIENT}
   * (`fixture-device`, scopes `read` and `write`).
   *
   * The feature set includes an in-memory `RateLimiter`, because the core
   * requires one for device authorization. Device lookups and decisions are
   * therefore rate limited as in production: 10 per signed-in caller per 15
   * minutes, then `429`.
   */
  readonly features?: boolean;
  /**
   * Mount the organization module (orgs, members, invitations, domains, teams,
   * roles), including an in-memory domain store and a `DomainVerifier` that
   * answers `true` for the domains pushed into `publishedDnsDomains`.
   */
  readonly organization?: boolean;
  /** Enable multi-session device lists (several accounts in one browser). */
  readonly multiSession?: { readonly maximumSessions?: number };
  /** `Http.make`'s mount `prefix`. */
  readonly prefix?: string;
  /**
   * The attribute keys a sign-up may set (`Http.make`'s `signUpAttributes`).
   * Default none: as in production, a sign-up keeps no attribute.
   */
  readonly signUpAttributes?: ReadonlyArray<string>;
  /**
   * Mount `ApiKeyService` (an in-memory store and `RateLimiter`), so
   * `/api-keys` and `GET /api-keys/current` answer instead of `404`.
   */
  readonly apiKeys?: boolean;
  /**
   * The API-key authority attributes a key's owner may set (`Http.make`'s
   * `apiKeyClientAttributes`). Default none: as in production, `permissions`,
   * `remaining` and `rateLimit` are the server's.
   */
  readonly apiKeyClientAttributes?: ReadonlyArray<Http.ApiKeyAuthorityAttribute>;
  /** A layer merged into the server's services, such as `Logger.layer([...])` to capture its log. */
  readonly layer?: Layer.Layer<never>;
  /** The server's cookie settings beyond `secure: false` (`apiKeyHeaders`, …). */
  readonly cookie?: Http.CookieConfig;
  /** The `RateLimitStore` every limiter in the fixture runs on; default in-memory. */
  readonly rateLimitStore?: typeof Auth.RateLimit.RateLimitStore.Service;
  /** The services' `Hooks`, such as a plugin stack; default `Hooks.Default`. */
  readonly hooks?: Layer.Layer<Auth.Hooks.Hooks>;
  /** Where a request's country comes from (`Http.make`'s `clientGeo`). */
  readonly clientGeo?: Auth.ClientContext.ClientGeo;
  /**
   * `Http.make`'s `sessionDpop`, with an in-memory `OidcJwtReplayStore` to
   * spend each proof's `jti`.
   */
  readonly sessionDpop?: Http.AuthWebHandlerOptions["sessionDpop"];
  /**
   * `Http.make`'s `deviceBoundSessions`, with the fixture's root secret and
   * session store and an in-memory `OidcJwtReplayStore` in `services`.
   */
  readonly deviceBoundSessions?: Http.AuthWebHandlerOptions["deviceBoundSessions"];
  /**
   * Mount passkeys: `WebAuthnService` for the relying party
   * {@link FIXTURE_ORIGIN} and `PasskeySignInService` with this config
   * (`true` for its defaults). Drive them with `makeSoftAuthenticator`.
   */
  readonly passkeys?: boolean | Auth.MultiFactor.PasskeySignInConfig;
  /**
   * `WebAuthnConfig` fields for the `passkeys` service, over its defaults,
   * such as `userVerification: "preferred"`.
   */
  readonly webAuthn?: Omit<
    Auth.MultiFactor.WebAuthnConfig,
    "relyingPartyId" | "relyingPartyName" | "expectedOrigin"
  >;
  /**
   * Mount smartcard sign-in: `ClientCertificateVerifier` with `verifier` and
   * `ClientCertificateSignInService` with `signIn`, over an in-memory binding
   * store (`clientCertificateBindings`). A request carries the certificate in
   * the header `verifier.forwarded` names, as the proxy would forward it.
   */
  readonly clientCertificates?: {
    readonly verifier: Auth.ClientCertificate.ClientCertificateConfig;
    readonly signIn?: Auth.ClientCertificate.ClientCertificateSignInConfig;
  };
  /**
   * Mount wallet credentials: `DigitalCredentialVerifier` with `verifier` for
   * {@link FIXTURE_ORIGIN} and `WalletSignInService` with `signIn`, over
   * in-memory stores (`walletLinks`).
   */
  readonly wallets?: {
    readonly verifier: Omit<Auth.DigitalCredentials.DigitalCredentialVerifierConfig, "origins">;
    readonly signIn?: Auth.DigitalCredentials.WalletSignInConfig;
  };
  /**
   * Mount the OIDC provider with this config, over in-memory stores and a
   * `JwtService` signing with `jwtAlgorithm` (default its own default). With
   * `logout` and a `logoutSender`, clients are told when a session ends.
   */
  readonly oidcProvider?: Auth.OidcProvider.OidcProviderConfig & {
    readonly jwtAlgorithm?: Auth.Jwt.JwtAlgorithm;
    readonly logoutSender?: typeof Auth.OidcLogout.OidcLogoutSender.Service;
  };
  /**
   * Mount FedCM sign-in with this config, over in-memory stores. `fetch`
   * answers the providers' key sets, as another fixture's `handler` can.
   */
  readonly fedCm?: Auth.FedCm.FedCmConfig & { readonly fetch: typeof globalThis.fetch };
}

/** The FedCM sign-in service over `core`, when `options.fedCm` asks for it. */
const fedCmServices = <ROut, E, RIn>(
  { fedCm }: ServerFixtureOptions,
  core: Layer.Layer<ROut, E, RIn>,
  userStore: typeof Auth.OAuth.OAuthUserStore.Service,
) =>
  fedCm === undefined
    ? Layer.empty
    : Auth.FedCm.FedCmService.layer(fedCm).pipe(
        Layer.provide(
          Layer.mergeAll(
            core,
            Layer.succeed(Auth.OAuth.OAuthAccountStore)(memoryOAuthAccountStore()),
            Layer.succeed(Auth.OAuth.OAuthUserStore)(userStore),
            Auth.KeyValueStores.GoogleOneTapNonceStoreKV.pipe(
              Layer.provide(KeyValueStore.layerMemory),
            ),
            FetchHttpClient.layer.pipe(
              Layer.provide(Layer.succeed(FetchHttpClient.Fetch, fedCm.fetch)),
            ),
          ),
        ),
      );

/** The OIDC provider over `stores`, when `options.oidcProvider` asks for it. */
const oidcProviderServices = <ROut, E, RIn>(
  options: ServerFixtureOptions,
  stores: Layer.Layer<ROut, E, RIn>,
) => {
  if (options.oidcProvider === undefined) return Layer.empty;
  const { jwtAlgorithm, logoutSender, ...config } = options.oidcProvider;
  return Layer.provideMerge(
    Auth.OidcProvider.OidcProviderService.layer(config),
    Layer.mergeAll(
      stores,
      logoutSender === undefined
        ? Layer.empty
        : Layer.succeed(Auth.OidcLogout.OidcLogoutSender)(logoutSender),
      Layer.succeed(Auth.OidcLogout.OidcSessionClientStore)(
        Auth.OidcLogout.memoryOidcSessionClientStore(),
      ),
      Auth.Jwt.JwtService.layer({
        issuer: config.issuer,
        ...(jwtAlgorithm !== undefined && { algorithm: jwtAlgorithm }),
      }).pipe(Layer.provide(Layer.succeed(Auth.Jwt.JwtKeyStore)(memoryJwtKeyStore()))),
      Layer.succeed(Auth.OidcProvider.OidcClientStore)(memoryOidcClientStore()),
      Layer.succeed(Auth.OidcProvider.OidcCodeStore)(memoryOidcCodeStore()),
      Layer.succeed(Auth.OidcProvider.OidcTokenStore)(memoryOidcTokenStore()),
      Layer.succeed(Auth.OidcProvider.OidcConsentStore)(memoryOidcConsentStore()),
      Layer.succeed(Auth.OidcProvider.OidcJwtReplayStore)(
        Auth.OidcProvider.memoryOidcJwtReplayStore(),
      ),
      Layer.succeed(Auth.OidcProvider.OidcPushedRequestStore)(
        Auth.OidcProvider.memoryOidcPushedRequestStore(),
      ),
    ),
  );
};

/** The fixture's hooks, which tell `provider` of ended sessions when it does logout. */
const hooksLayer = (
  options: ServerFixtureOptions,
  provider:
    | Layer.Layer<never>
    | Layer.Layer<Auth.OidcProvider.OidcProviderService, never, Auth.RootSecret.RootSecret>,
) => {
  const hooks = options.hooks ?? Auth.Hooks.Hooks.Default;
  return options.oidcProvider?.logout === undefined
    ? hooks
    : Auth.Plugins.OidcLogoutPlugin.pipe(Layer.provide([hooks, provider]));
};

/** The replay store `sessionDpop` and `deviceBoundSessions` need, when the fixture is asked for either. */
const keyBindingLayer = (options: ServerFixtureOptions) =>
  options.sessionDpop === undefined && options.deviceBoundSessions === undefined
    ? Layer.empty
    : Layer.succeed(
        Auth.OidcProvider.OidcJwtReplayStore,
        Auth.OidcProvider.memoryOidcJwtReplayStore(),
      );

const keyBindingOptions = (options: ServerFixtureOptions) => ({
  ...(options.sessionDpop !== undefined && { sessionDpop: options.sessionDpop }),
  ...(options.deviceBoundSessions !== undefined && {
    deviceBoundSessions: options.deviceBoundSessions,
  }),
});

/** The smartcard sign-in service over `core`, when `options.clientCertificates` asks for it. */
const clientCertificateServices = <ROut, E, RIn>(
  options: ServerFixtureOptions,
  core: Layer.Layer<ROut, E, RIn>,
  bindings: MutableHashMap.MutableHashMap<
    string,
    Auth.ClientCertificateStore.ClientCertificateBinding
  >,
) =>
  options.clientCertificates === undefined
    ? Layer.empty
    : Layer.provideMerge(
        Auth.ClientCertificate.ClientCertificateSignInService.layer(
          options.clientCertificates.signIn,
        ),
        Layer.mergeAll(
          core,
          Layer.orDie(
            Auth.ClientCertificate.ClientCertificateVerifier.layer(
              options.clientCertificates.verifier,
            ),
          ),
          Layer.succeed(Auth.ClientCertificateStore.ClientCertificateStore)(
            memoryClientCertificateStore(bindings),
          ),
        ),
      ).pipe(Layer.provide(Auth.PlatformCrypto.layer));

/** The wallet sign-in service over `core`, when `options.wallets` asks for it. */
const walletServices = <ROut, E, RIn>(
  options: ServerFixtureOptions,
  core: Layer.Layer<ROut, E, RIn>,
  sessionStore: typeof Auth.SessionStore.SessionStore.Service,
  links: MutableHashMap.MutableHashMap<string, Auth.OAuth.OAuthAccount>,
) =>
  options.wallets === undefined
    ? Layer.empty
    : Auth.ReauthenticationService.ReauthenticationService.layer.pipe(
        Layer.provideMerge(
          Auth.DigitalCredentials.WalletSignInService.layer(options.wallets.signIn),
        ),
        Layer.provide(
          Layer.mergeAll(
            core,
            Layer.orDie(
              Auth.DigitalCredentials.DigitalCredentialVerifier.layer({
                ...options.wallets.verifier,
                origins: [FIXTURE_ORIGIN],
              }),
            ),
            Layer.succeed(Auth.SessionStore.SessionStore)(sessionStore),
            Layer.succeed(Auth.OAuth.OAuthAccountStore)(memoryOAuthAccountStore(undefined, links)),
          ),
        ),
        Layer.provide(
          Layer.succeed(
            Auth.OidcProvider.OidcJwtReplayStore,
            Auth.OidcProvider.memoryOidcJwtReplayStore(),
          ),
        ),
        Layer.provide(Auth.PlatformCrypto.layer),
      );

/**
 * The origin the fixture's passkeys belong to: give it to
 * `makeSoftAuthenticator` and use it as the client's `baseUrl`.
 */
export const FIXTURE_ORIGIN = "http://client.test";

export const makeServerFixture = (options: ServerFixtureOptions = {}) => {
  const usersById = MutableHashMap.empty<string, Auth.Types.User>();
  const identifierRecords = MutableHashMap.empty<string, Auth.Identifier.Identifier>();
  const passwordHashes = MutableHashMap.empty<string, string>();
  const sessions = MutableHashMap.empty<string, Auth.Types.Session>();
  const verifications = MutableHashMap.empty<string, Auth.Email.EmailVerification>();
  const resets = MutableHashMap.empty<string, Auth.Password.PasswordResetToken>();
  let userSeq = 0;

  const createUser = (input: {
    readonly name?: string;
    readonly attributes?: Auth.Types.User["attributes"];
  }): Auth.Types.User => {
    const now = DateTime.nowUnsafe();
    const user: Auth.Types.User = {
      id: `user-${++userSeq}`,
      ...(input.name !== undefined && { name: input.name }),
      createdAt: now,
      updatedAt: now,
      attributes: input.attributes ?? {},
    };
    MutableHashMap.set(usersById, user.id, user);
    return user;
  };

  const getUserById = (userId: string) => Effect.sync(() => MutableHashMap.get(usersById, userId));

  const identifierStore = Auth.Identifier.memoryIdentifierStore(identifierRecords);

  const sessionStore = memorySessionStore(sessions);

  const userStore: typeof Auth.UserStore.UserStore.Service = {
    get: getUserById,
  };

  const emailPasswordStore: typeof Auth.Email.EmailPasswordStore.Service = {
    createUser: (input) => Effect.sync(() => ({ user: createUser(input), created: true })),
    getPasswordHash: (userId) => Effect.sync(() => MutableHashMap.get(passwordHashes, userId)),
    clearPasswordHash: (userId: string) =>
      Effect.sync(() => void MutableHashMap.remove(passwordHashes, userId)),
    setPasswordHash: (userId, hash) =>
      Effect.sync(() => void MutableHashMap.set(passwordHashes, userId, hash)),
  };

  const userServiceStore: typeof Auth.User.UserServiceStore.Service = {
    get: getUserById,
    update: (user) =>
      Effect.sync(() => {
        MutableHashMap.set(usersById, user.id, user);
        return user;
      }),
    ...memoryUserUpdates(usersById),
    delete: (userId) => Effect.sync(() => void MutableHashMap.remove(usersById, userId)),
  };

  const emailVerificationStore: typeof Auth.Email.EmailVerificationStore.Service = {
    create: (emailVerification) =>
      Effect.sync(
        () => (
          MutableHashMap.set(verifications, emailVerification.token, emailVerification),
          emailVerification
        ),
      ),
    get: (token) => Effect.sync(() => MutableHashMap.get(verifications, token)),
    consume: (token) => Effect.sync(() => take(verifications, token)),
    delete: (token) => Effect.sync(() => void MutableHashMap.remove(verifications, token)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(verifications, (verification, token) => {
          if (verification.userId === userId) MutableHashMap.remove(verifications, token);
        });
      }),
    getLatestByUserId: (userId) =>
      Effect.sync(() => {
        let latest = Option.none<Auth.Email.EmailVerification>();
        MutableHashMap.forEach(verifications, (verification) => {
          if (
            verification.userId === userId &&
            !Option.exists(latest, (emailVerification) =>
              DateTime.isGreaterThanOrEqualTo(emailVerification.createdAt, verification.createdAt),
            )
          ) {
            latest = Option.some(verification);
          }
        });
        return latest;
      }),
  };

  const passwordResetStore: typeof Auth.Password.PasswordResetStore.Service = {
    create: (reset) => Effect.sync(() => (MutableHashMap.set(resets, reset.token, reset), reset)),
    get: (token) => Effect.sync(() => MutableHashMap.get(resets, token)),
    consume: (token) => Effect.sync(() => take(resets, token)),
    delete: (token) => Effect.sync(() => void MutableHashMap.remove(resets, token)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(resets, (reset, token) => {
          if (reset.userId === userId) MutableHashMap.remove(resets, token);
        });
      }),
  };

  const passwordResetUserStore: typeof Auth.Password.PasswordResetUserStore.Service = {
    setPasswordHash: (userId, hash) =>
      Effect.sync(() => void MutableHashMap.set(passwordHashes, userId, hash)),
  };

  const stores = Layer.mergeAll(
    Layer.succeed(Auth.SessionStore.SessionStore)(sessionStore),
    Layer.succeed(Auth.UserStore.UserStore)(userStore),
    Layer.succeed(Auth.Identifier.IdentifierStore)(identifierStore),
    Layer.succeed(Auth.Email.EmailPasswordStore)(emailPasswordStore),
    Layer.succeed(Auth.Password.PasswordHasher)(hasher),
    Layer.succeed(Auth.Email.EmailVerificationStore)(emailVerificationStore),
    Layer.succeed(Auth.Password.PasswordResetStore)(passwordResetStore),
    Layer.succeed(Auth.Password.PasswordResetUserStore)(passwordResetUserStore),
    Layer.succeed(Auth.User.UserServiceStore)(userServiceStore),
  );
  // Built before `SessionService`, whose hooks tell the provider of ended sessions.
  const oidcProviderLayer = oidcProviderServices(options, stores);
  const storeLayer = Layer.merge(stores, hooksLayer(options, oidcProviderLayer));

  const sessionServiceLayer = Auth.SessionService.SessionService.layer({
    sessionExpiresIn: { activePeriod: HOUR, idlePeriod: HOUR },
  }).pipe(Layer.provide(storeLayer));

  // Stage 1: services needing only raw stores + Hooks + SessionService.
  const stage1 = Layer.mergeAll(
    storeLayer,
    sessionServiceLayer,
    Auth.User.UserService.layer().pipe(Layer.provide(storeLayer)),
    Auth.Email.EmailVerificationService.layer({ sendEmail: () => Effect.void }).pipe(
      Layer.provide(storeLayer),
    ),
  );

  // Stage 2: services needing stage-1 services (e.g. SessionService).
  const emailPasswordServiceLayer = Auth.Email.EmailPasswordService.layer().pipe(
    Layer.provide(stage1),
  );
  const passwordResetServiceLayer = Auth.Password.PasswordResetService.layer({
    sendResetPassword: () => Effect.void,
  }).pipe(Layer.provide(stage1));
  const stage2 = Layer.mergeAll(stage1, emailPasswordServiceLayer, passwordResetServiceLayer);

  // Stage 3: AuthLifecycleService needs EmailPasswordService + others from stage 2.
  const authLifecycleServiceLayer = Auth.AuthLifecycle.AuthLifecycleService.layer().pipe(
    Layer.provide(stage2),
  );

  const core = Layer.mergeAll(stage2, authLifecycleServiceLayer);

  // --- Optional feature modules (mounted only when asked for) ----------------
  //
  // Same staging rule as above: stores first, then the services that resolve
  // them at Layer-construction time. Delivery seams push into arrays so tests
  // can read the token/OTP a flow would have emailed or texted.

  const sentChangeEmail: Array<{ readonly newEmail: string; readonly token: string }> = [];
  const sentEmailChangeNotices: Array<{ readonly oldEmail: string; readonly newEmail: string }> =
    [];
  const sentDeleteTokens: string[] = [];
  const sentPhoneOtps: Array<{ readonly phoneNumber: string; readonly otp: string }> = [];
  const sentInvitations: Array<{
    readonly invitationId: string;
    readonly email: string;
    readonly token: string;
  }> = [];

  const anonymousUserStore: typeof Auth.Anonymous.AnonymousUserStore.Service = {
    createAnonymousUser: Effect.sync(() => createUser({ attributes: { isAnonymous: true } })),
    deleteUser: (userId) => Effect.sync(() => void MutableHashMap.remove(usersById, userId)),
  };

  const accountTokens = MutableHashMap.empty<string, Auth.AccountManagement.AccountToken>();
  const accountStore: typeof Auth.AccountManagement.AccountManagementStore.Service = {
    create: (token) =>
      Effect.sync(() => (MutableHashMap.set(accountTokens, token.token, token), token)),
    get: (token) => Effect.sync(() => MutableHashMap.get(accountTokens, token)),
    delete: (token) => Effect.sync(() => void MutableHashMap.remove(accountTokens, token)),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(accountTokens, (rec, text) => {
          if (rec.userId === userId) MutableHashMap.remove(accountTokens, text);
        });
      }),
  };

  const multiFactorRecords = MutableHashMap.empty<string, Auth.MultiFactor.MultiFactorRecord>();
  const multiFactorStore = memoryMultiFactorStore(multiFactorRecords);

  const pendingMultiFactors = MutableHashMap.empty<string, Auth.MultiFactor.PendingMultiFactor>();
  const pendingMultiFactorAttempts = MutableHashMap.empty<string, number>();
  const pendingMultiFactorStore: typeof Auth.MultiFactor.PendingMultiFactorStore.Service = {
    create: (pending) =>
      Effect.sync(() => (MutableHashMap.set(pendingMultiFactors, pending.token, pending), pending)),
    get: (token) => Effect.sync(() => MutableHashMap.get(pendingMultiFactors, token)),
    recordFailedAttempt: (token) =>
      Effect.sync(() => {
        const attempts =
          Option.getOrElse(MutableHashMap.get(pendingMultiFactorAttempts, token), () => 0) + 1;
        MutableHashMap.set(pendingMultiFactorAttempts, token, attempts);
        return attempts;
      }),
    consume: (token) =>
      Effect.sync(() => {
        MutableHashMap.remove(pendingMultiFactorAttempts, token);
        return take(pendingMultiFactors, token);
      }),
    delete: (token) =>
      Effect.sync(() => {
        MutableHashMap.remove(pendingMultiFactors, token);
        MutableHashMap.remove(pendingMultiFactorAttempts, token);
      }),
    deleteByUserId: (userId) =>
      Effect.sync(() => {
        MutableHashMap.forEach(pendingMultiFactors, (pending, token) => {
          if (pending.userId !== userId) return;
          MutableHashMap.remove(pendingMultiFactors, token);
          MutableHashMap.remove(pendingMultiFactorAttempts, token);
        });
      }),
  };

  const phoneOtpUserStore: typeof Auth.PhoneOtp.PhoneOtpUserStore.Service = {
    createUser: (input) => Effect.sync(() => ({ user: createUser(input), created: true })),
  };

  const featureBase = Layer.mergeAll(
    core,
    Layer.succeed(Auth.Anonymous.AnonymousUserStore)(anonymousUserStore),
    Layer.succeed(Auth.AccountManagement.AccountManagementStore)(accountStore),
    Layer.succeed(Auth.MultiFactor.MultiFactorStore)(multiFactorStore),
    Layer.succeed(Auth.MultiFactor.PendingMultiFactorStore)(pendingMultiFactorStore),
    Layer.succeed(Auth.PhoneOtp.PhoneOtpStore)(memoryPhoneOtpStore()),
    Layer.succeed(Auth.PhoneOtp.PhoneOtpUserStore)(phoneOtpUserStore),
    Layer.succeed(Auth.DeviceAuthorization.DeviceAuthorizationStore)(
      memoryDeviceAuthorizationStore(),
    ),
  );

  const multiFactorServiceLayer = Auth.MultiFactor.MultiFactorService.layer({
    issuer: "effect-auth-client-fixture",
  }).pipe(Layer.provide(featureBase));

  const featureLayer = Layer.mergeAll(
    featureBase,
    Auth.Anonymous.AnonymousService.layer().pipe(Layer.provide(featureBase)),
    Auth.Username.UsernameService.layer().pipe(Layer.provide(featureBase)),
    Auth.AccountManagement.AccountManagementService.layer({
      sendChangeEmailVerification: ({ newEmail, token }) =>
        Effect.sync(() => void sentChangeEmail.push({ newEmail, token })),
      sendEmailChangeNotice: ({ oldEmail, newEmail }) =>
        Effect.sync(() => void sentEmailChangeNotices.push({ oldEmail, newEmail })),
      sendDeleteAccountVerification: ({ token }) =>
        Effect.sync(() => void sentDeleteTokens.push(token)),
    }).pipe(Layer.provide(featureBase)),
    Auth.PhoneOtp.PhoneOtpService.layer({
      sendOtp: (phoneNumber, otp) =>
        Effect.sync(() => void sentPhoneOtps.push({ phoneNumber, otp })),
    }).pipe(Layer.provide(featureBase)),
    Auth.DeviceAuthorization.DeviceAuthorizationService.layer({
      verificationUri: "https://client.test/device",
      clients: [FIXTURE_DEVICE_CLIENT],
      // interval 0 so back-to-back polls in one test never hit `slow_down`.
      interval: 0,
    }).pipe(Layer.provide(featureBase)),
    multiFactorServiceLayer,
    // The gate is what makes password sign-in answer with `secondFactor`.
    Auth.MultiFactor.MultiFactorGateLayer.pipe(Layer.provide(multiFactorServiceLayer)),
  );

  // --- Organization module ---------------------------------------------------

  const orgs = MutableHashMap.empty<string, Auth.Organization.Organization>();
  const members: Auth.Organization.Member[] = [];
  const invitations = MutableHashMap.empty<string, Auth.Organization.Invitation>();
  const teams = MutableHashMap.empty<string, Auth.Organization.Team>();
  const teamMembers: Auth.Organization.TeamMember[] = [];
  const removeTeamMembers = (teamId: string): void => {
    const kept = teamMembers.filter((teamMember) => teamMember.teamId !== teamId);
    teamMembers.splice(0, teamMembers.length, ...kept);
  };
  const orgRoles = MutableHashMap.empty<string, Auth.Organization.OrgRole>();
  const domainRecords = MutableHashMap.empty<string, Auth.Organization.OrganizationDomain>();
  /** Domains whose DNS TXT record the stub verifier should "find". */
  const publishedDnsDomains = MutableHashSet.empty<string>();

  const organizationStore: Auth.Organization.OrganizationStoresImplementation = {
    createOrganization: (org) => Effect.sync(() => (MutableHashMap.set(orgs, org.id, org), org)),
    getOrganizationById: (id) => Effect.succeed(MutableHashMap.get(orgs, id)),
    getOrganizationBySlug: (slug) =>
      Effect.succeed(Array.findFirst(MutableHashMap.values(orgs), (value) => value.slug === slug)),
    updateOrganization: (org) => Effect.sync(() => (MutableHashMap.set(orgs, org.id, org), org)),
    deleteOrganization: (id) =>
      Effect.sync(() => {
        MutableHashMap.remove(orgs, id);
        MutableHashMap.forEach(orgRoles, (role, key) => {
          if (role.organizationId === id) MutableHashMap.remove(orgRoles, key);
        });
        MutableHashMap.forEach(teams, (team, teamId) => {
          if (team.organizationId !== id) return;
          MutableHashMap.remove(teams, teamId);
          removeTeamMembers(teamId);
        });
      }),
    createMember: (member) => Effect.sync(() => (members.push(member), member)),
    getMember: (organizationId, userId) =>
      Effect.succeed(
        Array.findFirst(
          members,
          (member) => member.organizationId === organizationId && member.userId === userId,
        ),
      ),
    getMemberById: (memberId) =>
      Effect.succeed(Array.findFirst(members, (member) => member.id === memberId)),
    updateMember: (member) =>
      Effect.sync(() => {
        const index = members.findIndex((match) => match.id === member.id);
        if (index >= 0) members[index] = member;
        return member;
      }),
    deleteMember: (memberId) =>
      Effect.sync(() => {
        const index = members.findIndex((member) => member.id === memberId);
        if (index >= 0) members.splice(index, 1);
      }),
    listMembersByOrganization: (organizationId) =>
      Effect.succeed(members.filter((member) => member.organizationId === organizationId)),
    listMembersByUser: (userId) =>
      Effect.succeed(members.filter((member) => member.userId === userId)),
    countMembersByOrganization: (organizationId) =>
      Effect.succeed(members.filter((member) => member.organizationId === organizationId).length),
    createInvitation: (invitation) =>
      Effect.sync(() => (MutableHashMap.set(invitations, invitation.id, invitation), invitation)),
    getInvitation: (id) => Effect.succeed(MutableHashMap.get(invitations, id)),
    updateInvitation: (invitation) =>
      Effect.sync(() => (MutableHashMap.set(invitations, invitation.id, invitation), invitation)),
    listInvitationsByOrganization: (organizationId) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(invitations)).filter(
          (value) => value.organizationId === organizationId,
        ),
      ),
    listInvitationsByEmail: (email) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(invitations)).filter(
          (value) => value.email === email,
        ),
      ),
    createTeam: (team) => Effect.sync(() => (MutableHashMap.set(teams, team.id, team), team)),
    getTeam: (teamId) => Effect.succeed(MutableHashMap.get(teams, teamId)),
    updateTeam: (team) =>
      Effect.sync(() => {
        if (!MutableHashMap.has(teams, team.id)) return Option.none();
        MutableHashMap.set(teams, team.id, team);
        return Option.some(team);
      }),
    deleteTeam: (teamId) =>
      Effect.sync(() => {
        MutableHashMap.remove(teams, teamId);
        removeTeamMembers(teamId);
      }),
    listTeams: (organizationId) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(teams)).filter(
          (value) => value.organizationId === organizationId,
        ),
      ),
    addTeamMember: (teamMember) => Effect.sync(() => (teamMembers.push(teamMember), teamMember)),
    getTeamMemberById: (teamMemberId) =>
      Effect.succeed(Array.findFirst(teamMembers, (teamMember) => teamMember.id === teamMemberId)),
    removeTeamMember: (teamId, userId) =>
      Effect.sync(() => {
        const index = teamMembers.findIndex(
          (teamMember) => teamMember.teamId === teamId && teamMember.userId === userId,
        );
        if (index >= 0) teamMembers.splice(index, 1);
      }),
    listTeamMembers: (teamId) =>
      Effect.succeed(teamMembers.filter((teamMember) => teamMember.teamId === teamId)),
    listTeamsForMember: (organizationId, userId) =>
      Effect.succeed(
        teamMembers
          .filter((teamMember) => teamMember.userId === userId)
          .map((teamMember) => Option.getOrUndefined(MutableHashMap.get(teams, teamMember.teamId)))
          .filter(
            (team): team is Auth.Organization.Team =>
              team !== undefined && team.organizationId === organizationId,
          ),
      ),
    upsertOrgRole: (role) =>
      Effect.sync(
        () => (MutableHashMap.set(orgRoles, `${role.organizationId} ${role.role}`, role), role),
      ),
    getOrgRole: (organizationId, role) =>
      Effect.succeed(MutableHashMap.get(orgRoles, `${organizationId} ${role}`)),
    getOrgRoleById: (orgRoleId) =>
      Effect.succeed(
        Array.findFirst(MutableHashMap.values(orgRoles), (value) => value.id === orgRoleId),
      ),
    listOrgRoles: (organizationId) =>
      Effect.succeed(
        Array.fromIterable(MutableHashMap.values(orgRoles)).filter(
          (value) => value.organizationId === organizationId,
        ),
      ),
    deleteOrgRole: (organizationId, role) =>
      Effect.sync(() => void MutableHashMap.remove(orgRoles, `${organizationId} ${role}`)),
  };

  const domainVerifier: typeof Auth.Organization.DomainVerifier.Service = {
    verify: (domain) => Effect.succeed(MutableHashSet.has(publishedDnsDomains, domain)),
  };

  const organizationBase = Layer.mergeAll(
    core,
    Layer.succeedContext(Auth.Organization.organizationStores(organizationStore)),
    Layer.succeed(Auth.Organization.OrganizationDomainStore)(
      Auth.Organization.memoryOrganizationDomainStore(domainRecords),
    ),
    Layer.succeed(Auth.Organization.DomainVerifier)(domainVerifier),
  );
  const organizationLayer = Layer.mergeAll(
    organizationBase,
    Auth.Organization.layer({
      // Clients resend at once; the cooldown has its own service tests.
      invitationResendCooldown: 0,
      sendInvitationEmail: ({ invitation, token }) =>
        Effect.sync(
          () =>
            void sentInvitations.push({
              invitationId: invitation.id,
              email: invitation.email,
              token,
            }),
        ),
    }).pipe(Layer.provide(organizationBase)),
  );

  // The feature set mounts device authorization, whose user-code limit needs a
  // RateLimiter (Http.make throws without one), so the feature set carries
  // an in-memory one. Device approve/deny are limited to 5 per user code per 15
  // minutes, as in production.
  const rateLimitStore = options.rateLimitStore ?? memoryRateLimitStore();
  const rateLimitStoreLayer = Layer.succeed(Auth.RateLimit.RateLimitStore, rateLimitStore);
  const rateLimiterLayer = Auth.RateLimit.RateLimiter.layer().pipe(
    Layer.provide(rateLimitStoreLayer),
  );

  // API keys over an in-memory store, with the RateLimiter their per-key
  // `rateLimit` runs on, and the UserStore that `verify` reads the key's
  // owner from.
  const apiKeyRecords = MutableHashMap.empty<string, Auth.ApiKey.ApiKey>();
  const apiKeyLayer = Auth.ApiKey.ApiKeyService.layer().pipe(
    Layer.provide(
      Layer.mergeAll(
        Layer.succeed(Auth.ApiKey.ApiKeyStore, memoryApiKeyStore(apiKeyRecords)),
        Layer.succeed(Auth.UserStore.UserStore)(userStore),
        rateLimiterLayer,
      ),
    ),
  );

  // Passkeys for FIXTURE_ORIGIN, over in-memory challenge and credential stores.
  const passkeyCredentials = MutableHashMap.empty<string, Auth.MultiFactor.WebAuthnCredential>();
  const webAuthnLayer = Auth.MultiFactor.WebAuthnService.layer({
    relyingPartyId: new URL(FIXTURE_ORIGIN).hostname,
    relyingPartyName: "Fixture",
    expectedOrigin: FIXTURE_ORIGIN,
    ...options.webAuthn,
  }).pipe(
    Layer.provide(
      Layer.mergeAll(
        core,
        Layer.succeed(Auth.MultiFactor.ChallengeStore)(memoryChallengeStore()),
        Layer.succeed(Auth.MultiFactor.CredentialStore)(memoryCredentialStore(passkeyCredentials)),
      ),
    ),
  );
  const passkeyLayer = Layer.provideMerge(
    Auth.MultiFactor.PasskeySignInService.layer(
      options.passkeys === undefined || options.passkeys === true || options.passkeys === false
        ? {}
        : options.passkeys,
    ),
    Layer.merge(core, webAuthnLayer),
  );

  const clientCertificateBindings = MutableHashMap.empty<
    string,
    Auth.ClientCertificateStore.ClientCertificateBinding
  >();
  const clientCertificateLayer = clientCertificateServices(
    options,
    core,
    clientCertificateBindings,
  );

  const walletLinks = MutableHashMap.empty<string, Auth.OAuth.OAuthAccount>();
  const walletLayer = walletServices(options, core, sessionStore, walletLinks);

  // The same store carries the per-recipient send caps.
  const services: Layer.Layer<Http.AuthServices> = Layer.mergeAll(
    core,
    options.features === true ? Layer.merge(featureLayer, rateLimiterLayer) : Layer.empty,
    options.organization === true ? organizationLayer : Layer.empty,
    options.apiKeys === true ? apiKeyLayer : Layer.empty,
    options.passkeys === undefined || options.passkeys === false ? Layer.empty : passkeyLayer,
    clientCertificateLayer,
    walletLayer,
    oidcProviderLayer,
    fedCmServices(options, core, {
      getUser: (userId) =>
        Effect.fromOption(MutableHashMap.get(usersById, userId)).pipe(
          Effect.mapError(
            () => new Auth.Errors.UserNotFoundError({ message: "User not found", userId }),
          ),
        ),
      createUser: (input) => Effect.sync(() => ({ user: createUser(input), created: true })),
    }),
    options.layer ?? Layer.empty,
    keyBindingLayer(options),
    options.deviceBoundSessions === undefined
      ? Layer.empty
      : Layer.merge(
          Layer.succeed(Auth.SessionStore.SessionStore)(sessionStore),
          testRootSecretLayer,
        ),
  ).pipe(Layer.provide(Layer.merge(rateLimitStoreLayer, testRootSecretLayer)));

  // The fixture runs one in-process client, with no client address, so the
  // per-address IP limit `Http.make` applies by default is off: it would
  // refuse every address-less request to a limited endpoint.
  const { handler } = Http.make({
    services,
    cookie: { ...options.cookie, secure: false },
    ...(options.prefix !== undefined && { prefix: options.prefix }),
    ipRateLimit: false,
    ...(options.multiSession !== undefined && { multiSession: options.multiSession }),
    ...(options.signUpAttributes !== undefined && { signUpAttributes: options.signUpAttributes }),
    ...(options.apiKeyClientAttributes !== undefined && {
      apiKeyClientAttributes: options.apiKeyClientAttributes,
    }),
    ...(options.clientGeo !== undefined && { clientGeo: options.clientGeo }),
    ...keyBindingOptions(options),
  });

  /**
   * Claim a `username` login handle for a user (there is no HTTP endpoint for
   * it: usernames are registered by the app, then used by a `POST /sessions` with a `username` credential).
   */
  const registerUsername = (userId: string, username: string): Auth.Identifier.Identifier => {
    const identifier = Auth.Identifier.makeIdentifier({
      userId,
      type: "username",
      value: username,
      now: DateTime.nowUnsafe(),
    });
    MutableHashMap.set(identifierRecords, identifier.id, identifier);
    return identifier;
  };

  return {
    handler,
    sessions,
    usersById,
    /** The API keys `apiKeys: true` stores, by id. */
    apiKeyRecords,
    /** The passkeys `passkeys` stores, by id. */
    passkeyCredentials,
    /** The smartcard bindings `clientCertificates` stores, by id. */
    clientCertificateBindings,
    /** The wallet credentials `wallets` linked. */
    walletLinks,
    identifierRecords,
    registerUsername,
    /** Change-email verifications the server "sent" (newest last). */
    sentChangeEmail,
    /** Notices of a requested email change, "sent" to the old address (newest last). */
    sentEmailChangeNotices,
    /** Delete-account tokens the server "sent". */
    sentDeleteTokens,
    /** Phone OTPs the server "texted". */
    sentPhoneOtps,
    /** Organization invitations the server "emailed", with their secret tokens (newest last). */
    sentInvitations,
    /** Domain claims the organization module stored. */
    domainRecords,
    /** Add a domain here to make the stub DNS verifier accept it. */
    publishedDnsDomains,
  };
};

/**
 * A `fetch` that dispatches to an in-process handler and emulates the
 * browser's cookie jar (the client relies on `credentials: "include"`) and
 * its `Sec-Fetch-Site: same-origin`, which `Http.make`'s CSRF check reads.
 */
export const makeCookieJarFetch = (
  handler: (request: Request) => Promise<Response>,
): typeof globalThis.fetch => {
  const jar = MutableHashMap.empty<string, string>();

  return async (input, init) => {
    const request = new Request(input, init);
    if (!request.headers.has("sec-fetch-site"))
      request.headers.set("sec-fetch-site", "same-origin");
    if (MutableHashMap.size(jar) > 0) {
      request.headers.set(
        "cookie",
        Array.fromIterable(jar)
          .map(([name, value]) => `${name}=${value}`)
          .join("; "),
      );
    }
    const response = await handler(request);
    Array.forEach(response.headers.getSetCookie(), (setCookie) => {
      const [pair = ""] = setCookie.split(";");
      const eq = pair.indexOf("=");
      if (eq <= 0) return;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (value === "" || setCookie.toLowerCase().includes("max-age=0")) {
        MutableHashMap.remove(jar, name);
      } else {
        MutableHashMap.set(jar, name, value);
      }
    });
    return response;
  };
};

export {
  makeSoftAuthenticator,
  type SoftAuthenticator,
  type SoftAuthenticatorOptions,
  type SoftCredential,
} from "./SoftAuthenticator.ts";
