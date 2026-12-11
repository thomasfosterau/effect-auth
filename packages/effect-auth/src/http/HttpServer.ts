import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as SessionBinding from "../SessionBinding.ts";
import * as DeviceBoundSession from "../DeviceBoundSession.ts";
import * as DateTime from "effect/DateTime";
import * as Order from "effect/Order";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Match from "effect/Match";
import * as Path from "effect/Path";
import * as Result from "effect/Result";
import * as Scheduler from "effect/Scheduler";
import * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import * as Arr from "effect/Array";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import * as Schema from "effect/Schema";
import * as Str from "effect/String";
import { Base64, Base64Url } from "effect/encoding";
import { resolveMessage } from "../Messages.ts";
import type {
  AuthError,
  ImpersonationForbiddenError,
  InteractiveSessionRequiredError,
  UnverifiedAccountError,
  LastOrganizationOwnerError,
  ResendTooSoonError,
  UserNotFoundError,
} from "../Errors.ts";
import * as Impersonation from "../Impersonation.ts";
import { CurrentSession } from "../SessionContext.ts";
import { HttpApiBuilder } from "effect/http-api";
import {
  Etag,
  HttpEffect,
  HttpPlatform,
  HttpRouter,
  HttpServerRequest,
  HttpServerResponse,
} from "effect/http";
import { Handlers, Middleware as JsonApiMiddleware } from "@thomasfosterau/effect-jsonapi";
import {
  AuthApi,
  getOpenApiSpec,
  type PendingDocument,
  type SecondFactorVerificationDocument,
  type SignedInDocument,
  type SignInDocument,
} from "./HttpApi.ts";
import * as SessionCookies from "../SessionCookies.ts";
import {
  ClientIP,
  DEFAULT_IPV6_RATE_LIMIT_PREFIX,
  isIpv6RateLimitPrefix,
  rateLimitAddressKey,
  resolveClientIP,
  type TrustedProxyConfig,
} from "../ClientIP.ts";
import { RateLimiter, type RateLimitConfig } from "../RateLimit.ts";
import { isRecipientSendCapped } from "../RecipientSendLimit.ts";
import { mergeNoStore, noStoreWithSetCookie } from "./CacheControl.ts";
import * as S from "./HttpApiSchema.ts";
import * as JsonApiErrors from "./JsonApiErrors.ts";
import * as Csrf from "./Csrf.ts";
import * as R from "./Resources.ts";
import { AuthLifecycleService } from "../AuthLifecycle.ts";
import { AuthenticationBucketStore, Hooks } from "../Hooks.ts";
import { clientAddressKeyedPlugins } from "../HooksClientAddress.ts";
import { SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { RootSecret } from "../RootSecret.ts";
import {
  EmailPasswordService,
  type SecondFactorChallenge,
  type SessionOrChallenge,
} from "../email/EmailPassword.ts";
import { IdentifierStore, lookupIdentifier, type Identifier } from "../Identifier.ts";
import { EmailSender, SmsSender } from "../Delivery.ts";
import { MagicLinkService } from "../MagicLink.ts";
import { AccountManagementService, type AccountTokenError } from "../AccountManagement.ts";
import * as Reauthentication from "../Reauthentication.ts";
import { type ReauthenticationProof, ReauthenticationService } from "../ReauthenticationService.ts";
import { AnonymousService } from "../Anonymous.ts";
import { PhoneOtpService } from "../PhoneOtp.ts";
import { UsernameService } from "../Username.ts";
import {
  type DeviceAuthorizationRequest,
  type DeviceCodeError,
  DeviceAuthorizationService,
  mayCreateApiKey,
} from "../DeviceAuthorization.ts";
import { EmailOtpService } from "../email/EmailOtp.ts";
import { MultiFactorService } from "../multifactor/MultiFactor.ts";
import { PasskeySignInService } from "../multifactor/PasskeySignIn.ts";
import { ClientCertificateSignInService } from "../ClientCertificate.ts";
import {
  type AuthenticationChallenge,
  base64UrlDecode,
  type RegistrationChallenge,
  type WebAuthnCredential,
  WebAuthnService,
} from "../multifactor/WebAuthn.ts";
import { PasswordHasher } from "../password/Password.ts";
import { EmailVerificationService } from "../email/EmailVerification.ts";
import { PasswordResetService } from "../password/PasswordReset.ts";
import {
  BAN_ATTRIBUTES,
  PASSWORD_COMPROMISED_ATTRIBUTE,
  onlyAttributes,
  SIGN_UP_PROTECTED_ATTRIBUTES,
  UserService,
  withoutAttributes,
} from "../User.ts";
import {
  missingPermission,
  notAMember,
  OrganizationError,
  OrganizationService,
  type Organization,
  type Member,
  type Invitation,
  type Team,
  type TeamMember,
  type OrgRole,
  type OrganizationDomain,
} from "../Organization.ts";
import {
  type AdminError,
  AdminService,
  type BanUserOptions,
  isAdmin,
  type ListUsersQuery,
} from "../Admin.ts";
import {
  ApiKeyService,
  type ApiKey,
  type ApiKeyCreateOptions,
  type ApiKeyError,
  type ApiKeyUpdate,
} from "../ApiKey.ts";
import { extractApiKey, fromHeaders } from "../SessionResolution.ts";
import { JwtService } from "../Jwt.ts";
import {
  OidcJwtReplayStore,
  OidcProviderService,
  type OidcClient,
  type OidcClientMetadata,
  type OidcProviderError,
  type OidcTokenError,
  type OidcTokenPresentation,
  type OidcRegistrationError,
  type RegisterOidcClientInput,
  type UpdateOidcClientInput,
} from "../OidcProvider.ts";
import {
  type RegisterProviderInput,
  type RegisterSamlProviderInput,
  samlCertificateWarnings,
  SsoService,
  type SsoError,
  type SsoProvider,
  type SsoSignInSelector,
} from "../Sso.ts";
import {
  ScimService,
  type ScimError,
  type ScimGroupInput,
  type ScimGroupResource,
  type ScimListQuery,
  type ScimUserInput,
  type ScimUserResource,
} from "../Scim.ts";
import type * as Errors from "../Errors.ts";
import { decodeMillis, lifetimeOrThrow } from "../Lifetime.ts";
import { SessionConfigError } from "../Errors.ts";
import {
  ClientAddressConfigError,
  ErrorCode,
  RateLimiterConfigError,
  ServicesBuildPendingError,
  SignUpAttributesConfigError,
} from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { constantTimeHashEqual, hashToken, allTokenDigests } from "../TokenHash.ts";
import { GoogleOneTapService } from "../GoogleOneTap.ts";
import {
  decodeSessionCacheCookie,
  sessionCacheGateAttributes,
  encodeSessionCacheCookie,
  resolveSessionCache,
  type ResolvedSessionCache,
  type SessionCacheConfig,
} from "../SessionCookieCache.ts";
import * as Types from "../Types.ts";
import { EmailPolicy, parseEmail } from "../Normalize.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { type ClientGeo, type ClientRequest, CurrentClientRequest } from "../ClientContext.ts";

/**
 * The services the auth handlers require. Your `services` layer must provide
 * all of these (a superset is fine): the core orchestration services plus the
 * `Hooks` service (provide `Hooks.Default` for no-op hooks, or a
 * `composePlugins([...])` stack). Every service here resolves its own
 * stores at Layer-construction time (`R = never`); compose each store into
 * the corresponding service's own `.layer(config)` call rather than
 * providing it here — e.g.
 * `EmailPasswordService.layer(cfg).pipe(Layer.provide(emailPasswordStore))`.
 *
 * `IdentifierStore` is the one exception: some handlers (e.g.
 * `sendVerificationEmail`, `listIdentifiers`) read it directly.
 */
export type AuthServices =
  | AuthLifecycleService
  | SessionService
  | EmailPasswordService
  | IdentifierStore
  | PasswordHasher
  | EmailVerificationService
  | PasswordResetService
  | UserService
  | Hooks;

/**
 * Server implementation for the auth HTTP contract.
 *
 * `make` turns the contract + your service layer into a standard
 * Web `Request => Response` handler that any framework can mount. Handlers call
 * the existing Effect services; the session cookie and session resolution are
 * handled here so framework integrations no longer hand-roll them.
 */

// -----------------------------------------------------------------------------
// Constants
// -----------------------------------------------------------------------------

/**
 * Response header name used by bearer mode to deliver the raw session token.
 *
 * When `bearerMode` is enabled, every session-issuing response carries this
 * header so native/mobile/CLI clients can store the token and present it as
 * `Authorization: Bearer <token>` on subsequent requests.
 */
export const BEARER_TOKEN_HEADER = "set-auth-token" as const;

// -----------------------------------------------------------------------------
// Cookie configuration
// -----------------------------------------------------------------------------

/**
 * Session cookie settings for the HTTP API.
 */
export interface CookieConfig {
  /** Cookie name. Default `conduit_session`. */
  readonly name?: string;
  /** Mark the cookie `Secure`. Default `true` (set `false` for local http). */
  readonly secure?: boolean;
  /** Cookie path. Default `/`. */
  readonly path?: string;
  /**
   * Apply the `__Host-` cookie name prefix for added security. When active the
   * browser enforces that the cookie is `Secure`, has no `Domain` attribute,
   * and has `Path=/`. Defaults to `true` when `secure` is `true` and `path`
   * is `/` (or not set). Set to `false` to opt out.
   *
   * Note: enabling this when `path` is not `/` forces the cookie path to `/`
   * so the prefix constraint is satisfied.
   */
  readonly hostPrefix?: boolean;
  /**
   * Signed session-data cookie cache. When enabled, a short-lived HMAC-signed
   * copy of the session + user is stored in a `${name}_data` cookie so
   * authenticated requests can be served without a session-store read (up to
   * `maxAge`). See {@link SessionCacheConfig}.
   */
  readonly cache?: SessionCacheConfig;
  /**
   * Record the sign-in method in a NON-httpOnly `${name}_last_method` cookie
   * whenever a sign-in endpoint issues a session, so login pages can
   * highlight the user's previous method (`"email-password"`,
   * `"magic-link"`, `"sso"`, ...). Pass `true` for a 30-day cookie or an
   * object to tune the lifetime (`{ maxAge: "7 days" }`; a number is
   * milliseconds). Pair with `LastLoginMethodPlugin` to
   * also record the method into `session.attributes.method` server-side.
   */
  readonly lastLoginMethod?: boolean | { readonly maxAge?: Duration.Input };
  /**
   * Issue the raw session token in a `set-auth-token` response header on
   * every session-issuing endpoint (sign-in, sign-up, magic-link verify,
   * OTP verify, OAuth callback, …) in addition to the normal `Set-Cookie`.
   *
   * Whatever the mode, no response body carries the token: every session
   * resource is named by its stored id, the token's digest.
   *
   * - `false` (default): sessions are issued only via httpOnly cookies.
   *   The httpOnly flag prevents client-side JavaScript from reading the
   *   token — the strongest option for browser clients.
   *
   * - `true` / `"always"`: every session-issuing response also carries
   *   `set-auth-token: <raw-token>`. The client **must** store this token
   *   in secure platform storage (iOS Keychain,
   *   Android EncryptedSharedPreferences, OS credential store) and present
   *   it as `Authorization: Bearer <token>` on subsequent requests.
   *   ⚠ The token is exposed outside the httpOnly boundary — suitable for
   *   native mobile/desktop/CLI clients where httpOnly cookies are
   *   unavailable. Do not use for browser clients without understanding the
   *   XSS exposure.
   *
   * - `"opt-in"`: same as `"always"`, but only when the incoming request
   *   includes an `x-use-bearer: 1` header. A single server can serve both
   *   browser (cookie) and native (bearer) clients without a separate
   *   deployment.
   *
   * CSRF note: bearer-token clients that omit the `Origin` or `Referer`
   * header bypass the CSRF origin check and are implicitly allowed. This is
   * safe because bearer tokens are not vulnerable to CSRF — a cross-site
   * request cannot attach a custom `Authorization` header.
   *
   * CORS note: if you serve browser-based native clients (e.g. Electron or
   * Capacitor) across origins, add `Access-Control-Expose-Headers:
   * set-auth-token` in your CORS middleware so JavaScript can read the
   * header from cross-origin responses.
   */
  readonly bearerMode?: boolean | "always" | "opt-in";
  /**
   * The header names `GET /api-keys/current` reads a machine API key from, the
   * first non-empty one winning. Default `["x-api-key"]`. A key is never read
   * from the URL or the query. This is `SessionResolution.CredentialConfig`'s
   * `apiKeyHeaders`: pass the same value to `RemoteSession.make`'s
   * `credentials` so the edge and the auth service agree on where the key is.
   */
  readonly apiKeyHeaders?: ReadonlyArray<string>;
}

/** Multiple concurrent accounts per client (device-scoped session list). */
export interface MultiSessionConfig {
  /** Maximum concurrent sessions retained per device. Default 5. */
  readonly maximumSessions?: number;
}

/**
 * A {@link CookieConfig} with every default applied, as the handlers use it.
 *
 * @internal
 */
export interface ResolvedCookieConfig {
  readonly name: string;
  readonly secure: boolean;
  readonly path: string;
  readonly cache: Option.Option<ResolvedSessionCache>;
  /** The device session list's cap, `None` without multi-session. */
  readonly multiSession: Option.Option<{ readonly maximumSessions: number }>;
  /** The last-login-method hint's lifetime, `None` when the hint is off. */
  readonly lastLoginMethod: Option.Option<{ readonly maxAge: number }>;
  readonly bearerMode: "always" | "opt-in" | false;
  readonly apiKeyHeaders?: ReadonlyArray<string>;
}

/**
 * Apply the defaults to a {@link CookieConfig} (and the multi-session settings).
 *
 * @internal
 */
export const resolveCookieConfig = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
): ResolvedCookieConfig => {
  // Name/path/secure derivation lives in `SessionCookies` so an app edge can
  // run the SAME derivation to learn which cookie to look for, without
  // restating the `__Host-` rule. There is deliberately only one copy.
  const naming = SessionCookies.resolveNaming(config);
  const bm = config?.bearerMode;
  return {
    name: naming.name,
    secure: naming.secure,
    path: naming.path,
    cache: resolveSessionCache(config?.cache),
    multiSession:
      multiSession === undefined
        ? Option.none()
        : Option.some({ maximumSessions: multiSession.maximumSessions ?? 5 }),
    lastLoginMethod:
      config?.lastLoginMethod === undefined || config.lastLoginMethod === false
        ? Option.none()
        : Option.some({
            maxAge: lifetimeOrThrow(
              "CookieConfig.lastLoginMethod.maxAge",
              "30 days",
              config.lastLoginMethod === true ? undefined : config.lastLoginMethod.maxAge,
            ),
          }),
    bearerMode: bm === true || bm === "always" ? "always" : bm === "opt-in" ? "opt-in" : false,
    ...(config?.apiKeyHeaders !== undefined && { apiKeyHeaders: config.apiKeyHeaders }),
  };
};

/** Name of the non-httpOnly last-login-method hint cookie. */
const lastMethodCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_last_method`;

/** Options for the last-login-method hint cookie: readable by page scripts. */
const lastMethodCookieOptions = (cfg: ResolvedCookieConfig, maxAge: number) =>
  ({
    httpOnly: false,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
    maxAge: Math.floor(maxAge / 1000),
  }) as const;

/** Name of the device session-list cookie. */
const multiCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_multi`;

/** The cookies that carry a session: the CSRF gate refuses them without an origin signal. */
const sessionCookieNames = (cfg: ResolvedCookieConfig): ReadonlyArray<string> => [
  cfg.name,
  multiCookieName(cfg),
];

/**
 * Parse the device session-id list from the request: its distinct ids, at
 * most `maximumSessions` of them (the newest, which the writer appends last),
 * so a forged cookie cannot make one request validate more.
 */
const readDeviceSessionIds = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): string[] => {
  const raw = request.cookies[multiCookieName(cfg)];
  if (Option.isNone(cfg.multiSession) || raw === undefined || raw === "") return [];
  // "." separates ids: safe inside a cookie value (session ids are hex /
  // base64url) and, unlike ",", it doesn't confuse Set-Cookie parsing.
  return Arr.takeRight(
    Arr.dedupe(raw.split(".").filter(Str.isNonEmpty)),
    cfg.multiSession.value.maximumSessions,
  );
};

/**
 * Name of the companion session-data cache cookie (`<name>_data`).
 *
 * @internal
 */
export const dataCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_data`;

const dataCookieOptions = (cfg: ResolvedCookieConfig, cache: ResolvedSessionCache) =>
  ({
    httpOnly: true,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
    maxAge: Math.floor(cache.maxAge / 1000),
  }) as const;

const sessionCookieOptions = (cfg: ResolvedCookieConfig, expiresAt: DateTime.Utc) =>
  ({
    httpOnly: true,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
    expires: DateTime.toDateUtc(expiresAt),
  }) as const;

/** Options for a browser-session cookie (cleared on browser close, no Max-Age/Expires). */
const sessionOnlyCookieOptions = (cfg: ResolvedCookieConfig) =>
  ({
    httpOnly: true,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
  }) as const;

/**
 * Name of the pre-login cookie that binds an SSO sign-in to the browser that
 * started it (`<name>_sso_state`).
 */
const ssoStateCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_sso_state`;

/** How long the pre-login cookie lives: as long as the SAML request and OAuth state do. */
const SSO_STATE_COOKIE_MAX_AGE_SECONDS = 10 * 60;

/**
 * Options for the pre-login cookie. The IdP posts the SAML response to the
 * ACS from its own site, a cross-site request, so the cookie is
 * `SameSite=None`, which browsers accept only on a `Secure` cookie: it is
 * `Secure` whatever `cfg.secure` says (browsers treat `http://localhost` as
 * secure).
 */
const ssoStateCookieOptions = (cfg: ResolvedCookieConfig, maxAge: number) =>
  ({
    httpOnly: true,
    sameSite: "none",
    secure: true,
    path: cfg.path,
    maxAge,
  }) as const;

/** The pre-login cookie the request carries, if any. */
const readSsoStateCookie = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): Option.Option<string> =>
  Option.filter(Option.fromUndefinedOr(request.cookies[ssoStateCookieName(cfg)]), Str.isNonEmpty);

/** Whether the pre-login cookie names exactly `state`, compared in constant time. */
const ssoStateMatches = (cookie: Option.Option<string>, state: string): Effect.Effect<boolean> =>
  Option.match(cookie, {
    onNone: () => Effect.succeed(false),
    onSome: (value) =>
      Effect.zipWith(digestToken(value), digestToken(state), constantTimeHashEqual),
  });

/** `response` clearing the pre-login cookie: a finished sign-in leaves none behind. */
const clearSsoStateCookie = (
  response: HttpServerResponse.HttpServerResponse,
  cfg: ResolvedCookieConfig,
) =>
  HttpServerResponse.setCookie(
    response,
    ssoStateCookieName(cfg),
    "",
    ssoStateCookieOptions(cfg, 0),
  ).pipe(Effect.orDie);

/** The channels whose one-time codes can be bound to their requester. */
type OtpAttemptChannel = "email" | "phone";

/**
 * The cookie holding the attempt id a bound one-time code redeems beside
 * (`EmailOtpConfig.requesterBinding`, `PhoneOtpConfig.requesterBinding`):
 * one per channel, so an email code and an SMS code in flight keep theirs.
 */
const otpAttemptCookieName = (cfg: ResolvedCookieConfig, channel: OtpAttemptChannel): string =>
  `${cfg.name}_otp_${channel}`;

/**
 * Keep a bound code's attempt id in its `HttpOnly` cookie, for the browser
 * session: the attempt id alone redeems nothing, so it needs no expiry of its
 * own, and the code's record expires it.
 */
const setOtpAttemptCookie = (
  cfg: ResolvedCookieConfig,
  channel: OtpAttemptChannel,
  attemptId: Option.Option<string>,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  Option.match(attemptId, {
    onNone: () => Effect.void,
    onSome: (id) =>
      setResponseCookie(otpAttemptCookieName(cfg, channel), id, {
        httpOnly: true,
        sameSite: "lax",
        secure: cfg.secure,
        path: cfg.path,
      }),
  });

/** The attempt id the request carries for `channel`'s code, if any. */
const readOtpAttempt = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  channel: OtpAttemptChannel,
): { readonly attemptId?: string } => {
  const value = request.cookies[otpAttemptCookieName(cfg, channel)];
  return value === undefined || value === "" ? {} : { attemptId: value };
};

const clearCookieOptions = (cfg: ResolvedCookieConfig) =>
  ({
    httpOnly: true,
    sameSite: "lax",
    secure: cfg.secure,
    path: cfg.path,
    maxAge: 0,
  }) as const;

// -----------------------------------------------------------------------------
// Session resolution (Authorization header, then cookie)
// -----------------------------------------------------------------------------

/**
 * Read the raw session token from a request's `Authorization: Bearer` (or `Token`, or `DPoP`) header or session cookie.
 *
 * @internal
 */
export const sessionIdFromRequest = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): Option.Option<string> => {
  const auth = request.headers["authorization"];
  if (auth) {
    const [scheme, value] = auth.split(" ");
    if ((scheme === "Token" || scheme === "Bearer" || scheme === "DPoP") && value) {
      return Option.some(value);
    }
  }
  return Option.fromUndefinedOr(request.cookies[cfg.name]);
};

// -----------------------------------------------------------------------------
// Handlers
// -----------------------------------------------------------------------------

/**
 * The most the attributes a sign-up keeps (after the
 * {@link AuthWebHandlerOptions.signUpAttributes} allow-list) may take, as JSON
 * text in UTF-8: 4096 bytes. A sign-up whose kept attributes are larger
 * is refused with `400`; keys the allow-list drops never count.
 *
 * @since 0.1.0
 * @category constants
 */
export const SIGN_UP_ATTRIBUTES_MAX_BYTES = 4096;

const encodeJsonText = Schema.encodeSync(Schema.fromJsonString(Schema.Json));
const utf8 = new TextEncoder();

/**
 * The sign-up input for a `POST /users` payload: of its `attributes`, only the
 * keys `allowed` names, and those within {@link SIGN_UP_ATTRIBUTES_MAX_BYTES}.
 * Any other key is dropped without an error, so the answer does not
 * tell a caller which keys the server guards. The services strip the
 * server-only, ban and SCIM keys again, whatever `allowed` names.
 */
const signUpInput = (payload: S.SignUpPayload, allowed: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const attributes = Option.flatMap(Option.fromUndefinedOr(payload.attributes), (given) =>
      onlyAttributes(given, allowed),
    );
    if (
      Option.isSome(attributes) &&
      utf8.encode(encodeJsonText(attributes.value)).length > SIGN_UP_ATTRIBUTES_MAX_BYTES
    ) {
      return yield* new S.BadRequest({
        message: `Sign-up attributes must be at most ${SIGN_UP_ATTRIBUTES_MAX_BYTES} bytes as JSON`,
        code: "INVALID_INPUT",
      });
    }
    return {
      email: payload.email,
      password: payload.password,
      ...(payload.name !== undefined && { name: payload.name }),
      ...(Option.isSome(attributes) && { attributes: attributes.value }),
      ...(payload.captchaToken !== undefined && { captchaToken: payload.captchaToken }),
    };
  });

// -----------------------------------------------------------------------------
// Optional feature resolution
//
// Magic link, email OTP and multi-factor are optional plugins: their services
// are NOT part of `AuthServices`. Handlers resolve them with
// `Effect.serviceOption` and answer 404 when absent. Because the service
// METHODS declare their store requirements in `R`, the store tags are
// resolved optionally too and provided into each method call, keeping the
// handlers' `R` inside `AuthServices`.
// -----------------------------------------------------------------------------

/**
 * Resolve an optional service, or fail with 404. Every orchestration service
 * resolves its own stores at Layer-construction time (R = never), so
 * presence of the top-level service tag is the only thing to check here —
 * there is nothing left to provide per-call.
 */
const resolveOptional = <I, S>(tag: Context.Key<I, S>, notEnabledMessage: string) =>
  Effect.gen(function* () {
    const service = yield* Effect.serviceOption(tag);
    if (Option.isNone(service)) {
      return yield* new S.NotFound({ message: notEnabledMessage });
    }
    return { service: service.value };
  });

/** Resolve the magic link service, or fail with 404. */
const resolveMagicLink = resolveOptional(MagicLinkService, "Magic link is not enabled");

/** Resolve the WebAuthn service, or fail with 404. */
const resolveWebAuthn = resolveOptional(WebAuthnService, "Passkeys are not enabled");

/** Resolve the passkey sign-in service, or fail with 404. */
const resolvePasskeySignIn = resolveOptional(
  PasskeySignInService,
  "Passkey sign-in is not enabled",
);

/** Resolve the email OTP service, or fail with 404. */
const resolveEmailOtp = resolveOptional(EmailOtpService, "Email OTP is not enabled");

/** Resolve the multi-factor service, or fail with 404. */
const resolveMultiFactor = resolveOptional(
  MultiFactorService,
  "Two-factor authentication is not enabled",
);

/** Resolve the account-management service, or fail with 404. */
const resolveAccountManagement = resolveOptional(
  AccountManagementService,
  "Account management is not enabled",
);

/** Resolve the device-authorization service, or fail with 404. */
const resolveDevice = resolveOptional(
  DeviceAuthorizationService,
  "Device authorization is not enabled",
);

/** Resolve the username service, or fail with 404. */
const resolveUsername = resolveOptional(UsernameService, "Username sign-in is not enabled");

/** Resolve the phone OTP service, or fail with 404. */
const resolvePhoneOtp = resolveOptional(PhoneOtpService, "Phone OTP is not enabled");

/** Resolve the anonymous service, or fail with 404. */
const resolveAnonymous = resolveOptional(AnonymousService, "Anonymous sign-in is not enabled");

/** Resolve the organization service, or fail with 404. */
const resolveOrganization = resolveOptional(OrganizationService, "Organizations are not enabled");

/** Resolve the admin service, or fail with 404. */
const resolveAdmin = resolveOptional(AdminService, "Admin is not enabled");

/** Resolve the API-key service, or fail with 404. */
const resolveApiKey = resolveOptional(ApiKeyService, "API keys are not enabled");

/** `decodeURIComponent`, with a malformed percent-escape as `None` rather than a throw. */
const decodeUriComponent: (encoded: string) => Option.Option<string> =
  Option.liftThrowable(decodeURIComponent);

/**
 * The client credentials of a token request. A Basic Authorization header
 * takes precedence over body credentials (RFC 6749 §2.3.1); a header that is
 * not base64 carries none, so the body's (if any) apply. Both parts are
 * form-encoded, and a malformed escape is a bad credential, not a server fault.
 */
const tokenClientCredentials = (
  body: Pick<S.OidcTokenPayload, "client_id" | "client_secret">,
  authorization?: string,
): Effect.Effect<
  { readonly clientId?: string; readonly clientSecret?: string },
  S.OAuthError | S.OAuthInvalidClient,
  HttpServerRequest.HttpServerRequest
> => {
  const fromBody = {
    ...(body.client_id !== undefined && { clientId: body.client_id }),
    ...(body.client_secret !== undefined && { clientSecret: body.client_secret }),
  };
  if (authorization === undefined || !authorization.startsWith("Basic ")) {
    return Effect.succeed(fromBody);
  }
  const decoded = Result.getOrElse(Base64.decodeString(authorization.slice(6)), () => "");
  const sep = decoded.indexOf(":");
  if (sep < 0) return Effect.succeed(fromBody);
  const id = decodeUriComponent(decoded.slice(0, sep));
  const secret = decodeUriComponent(decoded.slice(sep + 1));
  return Option.isSome(id) && Option.isSome(secret)
    ? Effect.succeed({ clientId: id.value, clientSecret: secret.value })
    : tokenError("invalid_client", "Malformed client credentials");
};

/**
 * The client authentication of a token or revocation request: its
 * credentials ({@link tokenClientCredentials}) and any RFC 7523 §2.2
 * assertion, keyed as the OIDC service takes them.
 */
const oidcClientAuthentication = (
  body: Pick<
    S.OidcTokenPayload,
    "client_id" | "client_secret" | "client_assertion_type" | "client_assertion"
  >,
  authorization?: string,
) =>
  Effect.map(tokenClientCredentials(body, authorization), (credentials) => ({
    ...credentials,
    ...(body.client_assertion_type !== undefined && {
      clientAssertionType: body.client_assertion_type,
    }),
    ...(body.client_assertion !== undefined && { clientAssertion: body.client_assertion }),
  }));

/**
 * A token request's RFC 9449 `DPoP` header. Several headers (joined with a
 * comma, which no compact JWS holds) are refused, as §4.3 requires.
 */
const dpopProofHeader = (request: HttpServerRequest.HttpServerRequest) => {
  const proof = request.headers["dpop"];
  if (proof === undefined) return Effect.succeed({});
  return proof.includes(",")
    ? tokenError("invalid_dpop_proof", "Exactly one DPoP header is allowed")
    : Effect.succeed({ dpopProof: proof });
};

/**
 * The access token a resource request presents and how (RFC 6750 `Bearer`,
 * RFC 9449 `DPoP` with its proof), or `None` without one. The scheme is
 * matched without regard to case (RFC 9110 §11.1).
 */
const presentedAccessToken = (
  request: HttpServerRequest.HttpServerRequest,
): Option.Option<{ readonly token: string; readonly presentation: OidcTokenPresentation }> => {
  const auth = request.headers["authorization"];
  const space = auth?.indexOf(" ") ?? -1;
  if (auth === undefined || space < 0) return Option.none();
  const scheme = auth.slice(0, space).toLowerCase();
  const token = auth.slice(space + 1);
  if (token === "") return Option.none();
  if (scheme === "bearer") return Option.some({ token, presentation: { scheme: "Bearer" } });
  if (scheme !== "dpop") return Option.none();
  const proof = request.headers["dpop"];
  return Option.some({
    token,
    presentation: {
      scheme: "DPoP",
      ...(proof !== undefined && !proof.includes(",") && { dpopProof: proof }),
    },
  });
};

/** A token or revocation endpoint's failures, as the RFC tier answers them. */
const answerTokenErrors = <A, R>(effect: Effect.Effect<A, OidcTokenError | AuthError, R>) =>
  effect.pipe(
    Effect.catchTags({
      OidcTokenError: (e) => tokenError(e.error, e.description),
      AuthError: (e) => internalServerError(e),
    }),
  );

/** Resolve the JWT service, or fail with 404. */
const resolveJwt = resolveOptional(JwtService, "JWT is not enabled");

/** Resolve the SSO service, or fail with 404. */
const resolveSso = resolveOptional(SsoService, "SSO is not enabled");

/** Resolve the Google One Tap service, or fail with 404. */
const resolveGoogleOneTap = resolveOptional(GoogleOneTapService, "Google One Tap is not enabled");

/** Resolve the OIDC provider service, or fail with 404. */
const resolveOidcProvider = resolveOptional(OidcProviderService, "OIDC provider is not enabled");

// --- Encoders for the organization / API-key domain types --------------------

// The stored record leaves the newer fields optional (rows written before they
// existed keep working); the wire view is total, so clients never branch on
// "absent means the default".
/** The `organizations` resource of a stored organization. */
const organizationResource = (o: Organization): R.Organization =>
  R.Organization.make({
    id: o.id,
    attributes: {
      name: o.name,
      slug: o.slug,
      ...(o.logo !== undefined && { logo: o.logo }),
      metadata: o.metadata,
      defaultRole: o.defaultRole ?? "member",
      jitProvisioning: o.jitProvisioning ?? false,
      createdAt: DateTime.toEpochMillis(o.createdAt),
    },
  });

/** The `organization-members` resource of a stored membership. */
const memberResource = (m: Member): R.OrganizationMember =>
  R.OrganizationMember.make({
    id: m.id,
    attributes: {
      role: m.role,
      status: m.status ?? "active",
      ...(m.previousRole !== undefined && { previousRole: m.previousRole }),
      createdAt: DateTime.toEpochMillis(m.createdAt),
    },
    relationships: {
      organization: { data: R.Organization.ref(m.organizationId) },
      user: { data: R.User.ref(m.userId) },
    },
  });

/** A stored domain claim's `organization-domains` attributes. */
const domainAttributes = (d: OrganizationDomain) => ({
  domain: d.domain,
  verificationState: d.verificationState,
  verificationStrategy: d.verificationStrategy,
  ...(d.verificationToken !== undefined && { verificationToken: d.verificationToken }),
  createdAt: DateTime.toEpochMillis(d.createdAt),
  ...(d.verifiedAt !== undefined && { verifiedAt: DateTime.toEpochMillis(d.verifiedAt) }),
});

/** The `organization-domains` resource of a stored domain claim, as a tenant reads it. */
const domainResource = (d: OrganizationDomain): R.OrganizationDomain =>
  R.OrganizationDomain.make({
    id: d.id,
    attributes: domainAttributes(d),
    relationships: { organization: { data: R.Organization.ref(d.organizationId) } },
  });

/** The `organization-domains` resource of a stored domain claim, with its attester. */
const operatorDomainResource = (d: OrganizationDomain): R.OperatorOrganizationDomain =>
  R.OperatorOrganizationDomain.make({
    id: d.id,
    attributes: domainAttributes(d),
    relationships: {
      organization: { data: R.Organization.ref(d.organizationId) },
      attester: { data: d.attestedBy === undefined ? null : R.User.ref(d.attestedBy) },
    },
  });

/** The `invitations` resource of a stored invitation. */
const invitationResource = (i: Invitation): R.Invitation =>
  R.Invitation.make({
    id: i.id,
    attributes: {
      email: i.email,
      role: i.role,
      status: i.status,
      expiresAt: DateTime.toEpochMillis(i.expiresAt),
      createdAt: DateTime.toEpochMillis(i.createdAt),
    },
    relationships: {
      organization: { data: R.Organization.ref(i.organizationId) },
      inviter: { data: R.User.ref(i.inviterId) },
    },
  });

/** The `teams` resource of a stored team. */
const teamResource = (t: Team): R.Team =>
  R.Team.make({
    id: t.id,
    attributes: {
      name: t.name,
      createdAt: DateTime.toEpochMillis(t.createdAt),
      updatedAt: DateTime.toEpochMillis(t.updatedAt),
    },
    relationships: { organization: { data: R.Organization.ref(t.organizationId) } },
  });

/** The `team-members` resource of a stored team membership. */
const teamMemberResource = (m: TeamMember): R.TeamMember =>
  R.TeamMember.make({
    id: m.id,
    attributes: { createdAt: DateTime.toEpochMillis(m.createdAt) },
    relationships: {
      team: { data: R.Team.ref(m.teamId) },
      user: { data: R.User.ref(m.userId) },
    },
  });

/** The `organization-roles` resource of a stored custom role definition. */
const orgRoleResource = (r: OrgRole): R.OrganizationRole =>
  R.OrganizationRole.make({
    id: r.id,
    attributes: {
      role: r.role,
      permissions: r.permissions,
      createdAt: DateTime.toEpochMillis(r.createdAt),
      updatedAt: DateTime.toEpochMillis(r.updatedAt),
    },
    relationships: { organization: { data: R.Organization.ref(r.organizationId) } },
  });

/**
 * The fields of a SAML connection that its registration and its stored record
 * share, each optional one left out when absent.
 */
const samlConnection = <Algorithm extends string>(p: {
  readonly domain: string;
  readonly entityId: string;
  readonly ssoUrl: string;
  readonly idpCertificates: ReadonlyArray<string>;
  readonly spEntityId: string;
  readonly acsUrl: string;
  readonly signatureAlgorithms?: ReadonlyArray<Algorithm>;
  readonly wantAssertionsSigned?: boolean;
  readonly wantAuthnResponseSigned?: boolean;
  readonly forceAuthn?: boolean;
}) => ({
  protocol: "saml" as const,
  domain: p.domain,
  entityId: p.entityId,
  ssoUrl: p.ssoUrl,
  idpCertificates: p.idpCertificates,
  spEntityId: p.spEntityId,
  acsUrl: p.acsUrl,
  ...(p.signatureAlgorithms !== undefined && { signatureAlgorithms: p.signatureAlgorithms }),
  ...(p.wantAssertionsSigned !== undefined && { wantAssertionsSigned: p.wantAssertionsSigned }),
  ...(p.wantAuthnResponseSigned !== undefined && {
    wantAuthnResponseSigned: p.wantAuthnResponseSigned,
  }),
  ...(p.forceAuthn !== undefined && { forceAuthn: p.forceAuthn }),
});

/**
 * The attributes of an SSO connection's `sso-providers` resource, one arm of
 * the `protocol` union at a time. Neither arm carries a secret: the OIDC arm
 * drops `clientSecret`, and both drop the registrar's `userId`.
 */
const ssoProviderAttributes = (p: SsoProvider, now: number): R.SsoProvider["attributes"] =>
  p.protocol === "saml"
    ? {
        ...samlConnection(p),
        certificateWarnings: samlCertificateWarnings(p, now),
        createdAt: DateTime.toEpochMillis(p.createdAt),
      }
    : {
        issuer: p.issuer,
        domain: p.domain,
        protocol: p.protocol,
        clientId: p.clientId,
        redirectUri: p.redirectUri,
        authorizationEndpoint: p.authorizationEndpoint,
        tokenEndpoint: p.tokenEndpoint,
        ...(p.userInfoEndpoint !== undefined && { userInfoEndpoint: p.userInfoEndpoint }),
        ...(p.jwksEndpoint !== undefined && { jwksEndpoint: p.jwksEndpoint }),
        scopes: p.scopes,
        createdAt: DateTime.toEpochMillis(p.createdAt),
      };

/** The `sso-providers` resource of a connection, its `organizationId` as a relationship. */
const ssoProviderResource = (provider: SsoProvider, now: number): R.SsoProvider =>
  R.SsoProvider.make({
    id: provider.id,
    attributes: ssoProviderAttributes(provider, now),
    relationships: {
      organization: {
        data:
          provider.organizationId === undefined
            ? null
            : R.Organization.ref(provider.organizationId),
      },
    },
  });

/**
 * The `oauth-clients` resource of a registered client: never the secret's
 * hash, the registration metadata or the registrar. JSON:API reserves `type`,
 * so the client's own type travels as `clientType`.
 */
const oauthClientResource = (c: OidcClient): R.OAuthClient =>
  R.OAuthClient.make({
    id: c.clientId,
    attributes: {
      name: c.name,
      redirectUris: c.redirectUris,
      clientType: c.type,
      skipConsent: c.skipConsent,
      disabled: c.disabled,
      metadata: c.metadata,
      createdAt: DateTime.toEpochMillis(c.createdAt),
      updatedAt: DateTime.toEpochMillis(c.updatedAt),
    },
  });

/**
 * Encode a client as an RFC 7591 §3.2.1 client information response. The
 * one-time `client_secret` / `registration_access_token` are added by the
 * registration handler; everything here is readable from the stored client.
 */
const encodeOidcRegistration = (
  c: OidcClient,
  registrationEndpoint: string,
): S.OidcRegistrationView => ({
  client_id: c.clientId,
  client_id_issued_at: Math.floor(DateTime.toEpochMillis(c.createdAt) / 1000),
  client_name: c.name,
  redirect_uris: c.redirectUris,
  grant_types: c.grantTypes ?? ["authorization_code"],
  response_types: c.responseTypes ?? ["code"],
  token_endpoint_auth_method:
    c.tokenEndpointAuthMethod ??
    (c.clientSecretHash === undefined ? "none" : "client_secret_basic"),
  scope: c.scope ?? "",
  ...(c.jwks !== undefined && { jwks: c.jwks }),
  ...(c.jwksUri !== undefined && { jwks_uri: c.jwksUri }),
  ...(c.dpopBoundAccessTokens === true && { dpop_bound_access_tokens: true }),
  registration_client_uri: `${registrationEndpoint}/${c.clientId}`,
});

/**
 * Map an `OidcRegistrationError` onto the HTTP contract: RFC 7591 §3.2.2 keeps
 * metadata failures at 400 with an `{ error, error_description }` body, while
 * `invalid_token` (RFC 7592 §2) is a 401 and `access_denied` a 403 — both in
 * this API's usual error shape, with the OAuth code carried in `code`.
 */
const registrationError = (
  e: OidcRegistrationError,
): Effect.Effect<never, S.OAuthError | S.Unauthorized | S.Forbidden> => {
  const message = e.description ?? e.error;
  if (e.error === "invalid_token") {
    return Effect.fail(new S.Unauthorized({ message, code: e.error }));
  }
  if (e.error === "access_denied") {
    return Effect.fail(new S.Forbidden({ message, code: e.error }));
  }
  return Effect.fail(
    new S.OAuthError({
      error: e.error,
      ...(e.description !== undefined && { error_description: e.description }),
    }),
  );
};

/**
 * An RFC 6749 §5.2 token-endpoint refusal: `{ error, error_description? }`,
 * `401` with `WWW-Authenticate` for `invalid_client`, `400` for the rest.
 */
const tokenError = (
  error: string,
  description?: string,
): Effect.Effect<
  never,
  S.OAuthError | S.OAuthInvalidClient,
  HttpServerRequest.HttpServerRequest
> => {
  const body = { ...(description !== undefined && { error_description: description }) };
  return error === "invalid_client"
    ? HttpEffect.appendPreResponseHandler((_request, response) =>
        Effect.succeed(
          HttpServerResponse.setHeader(response, "WWW-Authenticate", 'Basic realm="oauth"'),
        ),
      ).pipe(Effect.andThen(Effect.fail(new S.OAuthInvalidClient({ error, ...body }))))
    : Effect.fail(new S.OAuthError({ error, ...body }));
};

/** The `Authorization: Bearer` value of a request, if any. */
const bearerToken = (request: HttpServerRequest.HttpServerRequest): Option.Option<string> => {
  const auth = request.headers["authorization"];
  return auth !== undefined && auth.startsWith("Bearer ")
    ? Option.some(auth.slice(7))
    : Option.none();
};

/**
 * The RFC 7591 registration endpoint the provider advertises (always a string
 * in its RFC 8414 metadata), for the `registration_client_uri` it echoes.
 */
const registrationEndpointOf = (service: typeof OidcProviderService.Service): string => {
  const endpoint = service.getAuthorizationServerMetadata()["registration_endpoint"];
  return P.isString(endpoint) ? endpoint : "";
};

/**
 * Guard the RFC 7592 management endpoints: 404 when management is switched
 * off, 401 when the caller presents no registration access token at all (the
 * token itself is verified by the service, in constant time).
 */
const requireRegistrationAccessToken = (
  service: typeof OidcProviderService.Service,
  request: HttpServerRequest.HttpServerRequest,
): Effect.Effect<string, S.NotFound | S.Unauthorized, HttpServerRequest.HttpServerRequest> =>
  Effect.gen(function* () {
    if (!service.dynamicRegistration.management) {
      return yield* new S.NotFound({
        message: "Dynamic client registration management is not enabled",
      });
    }
    // The registration view is one client's, read with its own token.
    yield* noStore;
    const presented = bearerToken(request);
    if (Option.isNone(presented)) {
      return yield* new S.Unauthorized({
        message: "Missing registration access token",
        code: "invalid_token",
      });
    }
    const token = presented.value;
    return token;
  });

/** Decode an RFC 7591 registration body into the service's camelCase input. */
const registrationMetadata = (payload: S.OidcRegistrationPayload): OidcClientMetadata => ({
  redirectUris: payload.redirect_uris,
  ...(payload.token_endpoint_auth_method !== undefined && {
    tokenEndpointAuthMethod: payload.token_endpoint_auth_method,
  }),
  ...(payload.grant_types !== undefined && { grantTypes: payload.grant_types }),
  ...(payload.response_types !== undefined && { responseTypes: payload.response_types }),
  ...(payload.client_name !== undefined && { clientName: payload.client_name }),
  ...(payload.scope !== undefined && { scope: payload.scope }),
  ...(payload.jwks !== undefined && { jwks: payload.jwks }),
  ...(payload.jwks_uri !== undefined && { jwksUri: payload.jwks_uri }),
  ...(payload.dpop_bound_access_tokens !== undefined && {
    dpopBoundAccessTokens: payload.dpop_bound_access_tokens,
  }),
});

/**
 * The `api-keys` resource of a stored key, its owner as `user`: never the
 * key's hash or its refill bookkeeping.
 */
const apiKeyResource = (k: ApiKey): R.ApiKey =>
  R.ApiKey.make({
    id: k.id,
    attributes: {
      ...(k.name !== undefined && { name: k.name }),
      ...(k.prefix !== undefined && { prefix: k.prefix }),
      start: k.start,
      enabled: k.enabled,
      ...(k.expiresAt !== undefined && { expiresAt: DateTime.toEpochMillis(k.expiresAt) }),
      ...(k.lastUsedAt !== undefined && { lastUsedAt: DateTime.toEpochMillis(k.lastUsedAt) }),
      ...(k.permissions !== undefined && { permissions: k.permissions }),
      metadata: k.metadata,
      ...(k.remaining !== undefined && { remaining: k.remaining }),
      ...(k.rateLimit !== undefined && { rateLimit: k.rateLimit }),
      createdAt: DateTime.toEpochMillis(k.createdAt),
      updatedAt: DateTime.toEpochMillis(k.updatedAt),
    },
    relationships: { user: { data: R.User.ref(k.userId) } },
  });

/**
 * Log the real error server-side and return a generic 500 body so internal
 * implementation details are never exposed to clients.
 *
 * @internal
 */
export const internalServerError = (
  e: Cause.YieldableError,
): Effect.Effect<never, S.InternalServerError> =>
  Effect.logError("[effect-auth] internal error", e).pipe(
    Effect.flatMap(() =>
      Effect.fail(new S.InternalServerError({ message: "Internal server error" })),
    ),
  );

/**
 * An OIDC provider call's failures as the client sees them: a refusal is a
 * `400` carrying its message, an infrastructure failure a generic `500`.
 */
const oidcProviderFailures = <A, R>(
  effect: Effect.Effect<A, OidcProviderError | AuthError, R>,
): Effect.Effect<A, S.BadRequest | S.InternalServerError, R> =>
  effect.pipe(
    Effect.catchTags({
      OidcProviderError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
      AuthError: (e) => internalServerError(e),
    }),
  );

/**
 * {@link oidcProviderFailures} for a call made as the signed-in caller, where
 * an impersonation is refused: `403`.
 */
const oidcCallerFailures = <A, R>(
  effect: Effect.Effect<A, OidcProviderError | AuthError | ImpersonationForbiddenError, R>,
): Effect.Effect<A, S.BadRequest | S.Forbidden | S.InternalServerError, R> =>
  effect.pipe(
    Effect.catchTags({
      ImpersonationForbiddenError: (e) => forbiddenFor(e),
      OidcProviderError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
      AuthError: (e) => internalServerError(e),
    }),
  );

/**
 * Answer a lookup of the signed-in caller's own account: a user that has gone
 * since the session was resolved is `401`, a store failure a generic `500`.
 */
const asCaller = <A, R>(
  self: Effect.Effect<A, UserNotFoundError | AuthError, R>,
): Effect.Effect<A, S.Unauthorized | S.InternalServerError, R> =>
  Effect.catchTags(self, {
    UserNotFoundError: () => Effect.fail(new S.Unauthorized({ message: "Not authenticated" })),
    AuthError: (e) => internalServerError(e),
  });

/**
 * Answer an RFC 7591 / 7592 registration call: a registration refusal is the
 * RFC's error response (see `registrationError`), a store failure a generic
 * `500`.
 */
const asRegistration = <A, R>(
  self: Effect.Effect<A, OidcRegistrationError | AuthError, R>,
): Effect.Effect<A, S.OAuthError | S.Unauthorized | S.Forbidden | S.InternalServerError, R> =>
  Effect.catchTags(self, {
    OidcRegistrationError: registrationError,
    AuthError: (e) => internalServerError(e),
  });

/**
 * Per-caller limit on device-authorization lookups and decisions (RFC 8628
 * §5.2), through the `RateLimiter` in scope: one bucket per signed-in user,
 * so guessing different codes spends the same bucket. `make` refuses to build
 * a handler whose `services` hold the device service and no `RateLimiter`.
 * Outside `make` (the exported group layers composed by hand), a request with
 * no `RateLimiter` in scope is refused with `429`, unless the device service
 * was built with `allowMissingRateLimiter: true`. The per-address endpoint
 * rules count the same requests by client address.
 */
const USER_CODE_RATE_LIMIT: RateLimitConfig = {
  maxRequests: 10,
  window: "15 minutes",
  blockDuration: "30 minutes",
};

/** The JWT service's public keys as a JWK Set (`/jwks` and the OIDC provider's). */
const jwksDocument = Effect.fn("HttpServer.jwksDocument")(function* () {
  const jwt = yield* resolveJwt;
  const jwks = yield* jwt.service.getJwks.pipe(
    Effect.catchTags({ AuthError: (e) => internalServerError(e) }),
  );
  return { keys: [...jwks.keys] };
});

/**
 * Consume one token from `key`'s bucket, answering `429` when the bucket is
 * spent and `500` when the limiter's store fails.
 */
const consumeRateLimitToken = (
  rateLimiter: typeof RateLimiter.Service,
  key: string,
  limit: RateLimitConfig,
): Effect.Effect<void, S.TooManyRequests | S.InternalServerError> =>
  rateLimiter.consumeToken(key, limit).pipe(
    Effect.catchTags({
      RateLimitError: (e) => Effect.fail(new S.TooManyRequests({ message: e.message })),
      AuthError: (e) => internalServerError(e),
    }),
  );

const applyUserCodeRateLimit = (
  callerId: string,
  device: typeof DeviceAuthorizationService.Service,
): Effect.Effect<void, S.TooManyRequests | S.InternalServerError> =>
  Effect.gen(function* () {
    const rateLimiterOpt = yield* Effect.serviceOption(RateLimiter);
    if (Option.isNone(rateLimiterOpt)) {
      // The app opted out of the limit explicitly; nothing else skips it.
      if (device.allowMissingRateLimiter === true) return yield* Effect.void;
      return yield* refuseWithoutRateLimiter("the device user-code limit");
    }
    const key = `device-user-code:user:${callerId}`;
    return yield* consumeRateLimitToken(rateLimiterOpt.value, key, USER_CODE_RATE_LIMIT);
  });

/**
 * The refusal message when a request reaches a rate-limited endpoint with no
 * client address. The limiter cannot key such a request, so it is refused
 * rather than skipped or counted under a bucket that other callers share.
 */
const NO_CLIENT_ADDRESS = "Client address unavailable; this request cannot be rate limited";

/** The refusal message when a rate-limited request finds no `RateLimiter` in scope. */
const NO_RATE_LIMITER = "No RateLimiter in services; this request cannot be rate limited";

/**
 * Refuse a request whose limit has no `RateLimiter` to run on. The
 * refusal is the same `429` as a request with no client address: the request
 * cannot be rate limited, so it is not served. The misconfiguration is logged.
 */
const refuseWithoutRateLimiter = (limit: string): Effect.Effect<never, S.TooManyRequests> =>
  Effect.logError(
    `[effect-auth] ${limit} is configured with no RateLimiter in services; the request is refused`,
  ).pipe(Effect.andThen(Effect.fail(new S.TooManyRequests({ message: NO_RATE_LIMITER }))));

/**
 * Per-IP rate limit for anonymous dynamic client registration, through the
 * `RateLimiter` in scope. The window comes from the provider's own
 * configuration. `make` refuses to build a handler whose `services` enable
 * registration with no `RateLimiter`; outside `make`, a registration
 * with no `RateLimiter` in scope is refused with `429`.
 *
 * A caller with no resolvable client address (or no `ClientIP` service in
 * scope) is refused, never keyed under a shared bucket and never let through
 * uncounted. An IPv6 caller is keyed on its /64.
 */
const applyRegistrationRateLimit = (
  limit: RateLimitConfig,
): Effect.Effect<void, S.TooManyRequests | S.InternalServerError> =>
  Effect.gen(function* () {
    const rateLimiterOpt = yield* Effect.serviceOption(RateLimiter);
    if (Option.isNone(rateLimiterOpt)) {
      return yield* refuseWithoutRateLimiter("the dynamic client registration limit");
    }
    const clientIp = yield* Effect.serviceOption(ClientIP);
    const ip = Option.flatMap(clientIp, (resolved) => resolved.ip);
    if (Option.isNone(ip)) return yield* new S.TooManyRequests({ message: NO_CLIENT_ADDRESS });
    return yield* consumeRateLimitToken(
      rateLimiterOpt.value,
      `oidc-register:${rateLimitAddressKey(ip.value)}`,
      limit,
    );
  });

/**
 * The `IPRateLimitPlugin` half of the client-address check: the `Hooks`
 * include a plugin that keys on the client address and there is no
 * `trustedProxy`.
 */
const keyedPluginAddressError = (
  services: Context.Context<never>,
): Option.Option<ClientAddressConfigError> => {
  const hooks = Context.getOption(services, Hooks);
  const keyed = Option.isSome(hooks) ? clientAddressKeyedPlugins(hooks.value) : [];
  if (Arr.isReadonlyArrayEmpty(keyed)) return Option.none();
  return Option.some(
    new ClientAddressConfigError({
      message:
        `${keyed.join(", ")} keys its limits on the client address, and a Web Request has none under Http.make or Http.makeAsync. ` +
        "Set trustedProxy (for example ClientIP.cloudflare) to key the limits by the visitor's address.",
    }),
  );
};

/**
 * The dynamic client registration half of the client-address check: the
 * registration limit keys on the `ClientIP` this handler resolves from
 * `trustedProxy`, so registration needs the same address source.
 */
const registrationAddressError = (
  services: Context.Context<never>,
): Option.Option<ClientAddressConfigError> => {
  const oidc = Context.getOption(services, OidcProviderService);
  if (Option.isNone(oidc) || !oidc.value.dynamicRegistration.enabled) return Option.none();
  return Option.some(
    new ClientAddressConfigError({
      message:
        "Dynamic client registration (POST /register) is rate limited per client address, and a Web Request has none under Http.make or Http.makeAsync. " +
        "Set trustedProxy (for example ClientIP.cloudflare) to key the limit by the visitor's address.",
    }),
  );
};

/**
 * The limits configured with no `RateLimiter` in `services`:
 * `ipRateLimit`, dynamic client registration, or the device user-code limit
 * (whenever the device service is present, unless it opted out with
 * `allowMissingRateLimiter`).
 */
const rateLimiterError = (
  services: Context.Context<never>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<RateLimiterConfigError> => {
  if (Option.isSome(Context.getOption(services, RateLimiter))) return Option.none();
  const oidc = Context.getOption(services, OidcProviderService);
  const device = Context.getOption(services, DeviceAuthorizationService);
  const configured = [
    ...(options.ipRateLimit === false ? [] : ["ipRateLimit (on by default)"]),
    ...(Option.isSome(oidc) && oidc.value.dynamicRegistration.enabled
      ? ["the dynamic client registration limit (POST /register)"]
      : []),
    ...(Option.isSome(device) && device.value.allowMissingRateLimiter !== true
      ? ["the device user-code limit (lookups and decisions)"]
      : []),
  ];
  if (Arr.isReadonlyArrayEmpty(configured)) return Option.none();
  return Option.some(
    new RateLimiterConfigError({
      message:
        `${configured.join(", ")} configured with no RateLimiter in services, so the limit could not run. ` +
        "Compose RateLimiter.layer() with its RateLimitStore into services, or remove the limit " +
        "(ipRateLimit: false; for the device user-code limit, DeviceAuthorizationConfig.allowMissingRateLimiter: true).",
    }),
  );
};

/**
 * The build-time check of `make`'s `services`. Returns the error `make`
 * raises, or `None` when the services are consistent with the options:
 *
 * - The `Hooks` include a plugin that keys on the client address
 *   (`IPRateLimitPlugin`), or the OIDC provider enables dynamic client
 *   registration, and there is no `trustedProxy`. A Web `Request` has no
 *   socket address.
 * - A limit is configured with no `RateLimiter` ({@link rateLimiterError}).
 */
const servicesConfigError = (
  services: Context.Context<never>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<ClientAddressConfigError | RateLimiterConfigError | SessionConfigError> =>
  Option.firstSomeOf<ClientAddressConfigError | RateLimiterConfigError | SessionConfigError>([
    options.trustedProxy === undefined ? keyedPluginAddressError(services) : Option.none(),
    options.trustedProxy === undefined ? registrationAddressError(services) : Option.none(),
    rateLimiterError(services, options),
    sessionDpopError(services, options),
    deviceBoundSessionsError(services, options),
  ]);

/**
 * `deviceBoundSessions` without what it needs in `services`: the root secret
 * its challenges and bound cookies are MACs under, a replay store to spend each
 * proof's challenge in, and the session store a binding is written to.
 */
const deviceBoundSessionsError = (
  services: Context.Context<never>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<SessionConfigError> => {
  if (options.deviceBoundSessions === undefined || options.deviceBoundSessions === false) {
    return Option.none();
  }
  const missing = Arr.getSomes([
    Option.isNone(Context.getOption(services, RootSecret))
      ? Option.some("RootSecret")
      : Option.none<string>(),
    Option.isNone(Context.getOption(services, OidcJwtReplayStore))
      ? Option.some("OidcJwtReplayStore")
      : Option.none<string>(),
    Option.isNone(Context.getOption(services, SessionStore))
      ? Option.some("SessionStore")
      : Option.none<string>(),
  ]);
  return Arr.isReadonlyArrayNonEmpty(missing)
    ? Option.some(
        new SessionConfigError({
          message: `deviceBoundSessions needs ${Arr.join(missing, ", ")} in services. Compose them into services (OidcProvider.memoryOidcJwtReplayStore for a single process), or leave deviceBoundSessions off.`,
        }),
      )
    : Option.none();
};

/**
 * `sessionDpop` with no `OidcJwtReplayStore` in `services`: no proof's `jti`
 * could be spent, so a replayed proof would bind or present a session.
 */
const sessionDpopError = (
  services: Context.Context<never>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<SessionConfigError> =>
  options.sessionDpop === undefined ||
  options.sessionDpop === false ||
  Option.isSome(Context.getOption(services, OidcJwtReplayStore))
    ? Option.none()
    : Option.some(
        new SessionConfigError({
          message:
            "sessionDpop needs an OidcJwtReplayStore in services to spend each proof's jti. " +
            "Compose one (OidcProvider.memoryOidcJwtReplayStore for a single process) into services, or leave sessionDpop off.",
        }),
      );

/**
 * The same check as a layer, for `services` that finish building only after
 * `make` returns (asynchronous work while building). `make` cannot throw then,
 * so the handler's build fails with the error and every request rejects with
 * it. When the services build synchronously, `make` has already thrown, and
 * `makeAsync` waits for the build, so it never needs this layer.
 */
const requireServicesConfig = (options: AuthWebHandlerOptions<unknown>) =>
  Layer.effectDiscard(
    Effect.gen(function* () {
      const refused = servicesConfigError(yield* Effect.context(), options);
      if (Option.isNone(refused)) return yield* Effect.void;
      const error = refused.value;
      yield* Effect.logError(error.message);
      return yield* error;
    }),
  );

/**
 * A dispatcher that holds its tasks, by priority as Effect's own dispatcher
 * does, until `run` runs them or `handOver` moves them to another dispatcher.
 */
class HeldDispatcher implements Scheduler.SchedulerDispatcher {
  // Tasks by ascending priority, first in first out within a priority.
  private queued: Array<[priority: number, tasks: Array<() => void>]> = [];
  private target = Option.none<Scheduler.SchedulerDispatcher>();

  scheduleTask(task: () => void, priority: number): void {
    if (Option.isSome(this.target)) return this.target.value.scheduleTask(task, priority);
    this.enqueue(task, priority, false);
  }

  flush(): void {
    // While held, only `run` runs the queue. A caller that flushes to finish
    // synchronously sees no exit and takes its asynchronous path.
    if (Option.isSome(this.target)) this.target.value.flush();
  }

  /**
   * Run the queued tasks until `fiber` has an exit or nothing is queued. Like
   * Effect's dispatcher, it runs what is queued as one batch, so a task
   * scheduled while a batch runs waits for the next one. Returns whether it
   * ran a task.
   */
  run(fiber: Fiber.Fiber<unknown, unknown>): boolean {
    // `unfold` steps one batch at a time, so the batch count never grows the
    // stack.
    const batches = Arr.unfold(undefined, () =>
      Option.isNone(this.target) && fiber.pollUnsafe() === undefined
        ? Option.map(this.runBatch(fiber), (ran) => [ran, undefined] as const)
        : Option.none(),
    );
    return Arr.isReadonlyArrayNonEmpty(batches);
  }

  /** Run what is queued as one batch; `None` when nothing is queued. */
  private runBatch(fiber: Fiber.Fiber<unknown, unknown>): Option.Option<true> {
    const batch = this.queued.flatMap(([priority, tasks]) =>
      tasks.map((task) => [priority, task] as const),
    );
    if (Arr.isReadonlyArrayEmpty(batch)) return Option.none();
    this.queued = [];
    let next = 0;
    // `every` stops at the first task that finds `fiber` finished; a task
    // that throws stops the batch too, and the throw is rethrown below.
    const outcome = Result.try(() =>
      batch.every(([, task]) => {
        if (fiber.pollUnsafe() !== undefined) return false;
        next++;
        task();
        return true;
      }),
    );
    // The batch's unrun tasks go back ahead of those scheduled since.
    Arr.reverse(Arr.drop(batch, next)).forEach(([priority, task]) =>
      this.enqueue(task, priority, true),
    );
    if (Result.isFailure(outcome)) throw outcome.failure;
    return Option.some(true);
  }

  /** Move the queued tasks, and every task scheduled from now on, to `target`. */
  handOver(target: Scheduler.SchedulerDispatcher): void {
    if (Option.isSome(this.target)) return;
    this.target = Option.some(target);
    const queued = this.queued;
    this.queued = [];
    queued.forEach(([priority, tasks]) =>
      tasks.forEach((task) => target.scheduleTask(task, priority)),
    );
  }

  private enqueue(task: () => void, priority: number, first: boolean): void {
    // The first bucket at or above `priority`, or the end when there is none.
    const found = this.queued.findIndex(([bucketPriority]) => bucketPriority >= priority);
    const index = found === -1 ? this.queued.length : found;
    const bucket = this.queued[index];
    if (bucket !== undefined && bucket[0] === priority) {
      if (first) bucket[1].unshift(task);
      else bucket[1].push(task);
    } else {
      this.queued.splice(index, 0, [priority, [task]]);
    }
  }
}

/** An effect {@link runSynchronously} runs: its fiber, and how to drive it. */
interface SynchronousRun<A, E> {
  readonly fiber: Fiber.Fiber<A, E>;
  readonly run: () => boolean;
  readonly release: () => void;
}

/**
 * Run `effect` synchronously as far as it can go, the way `Effect.runSync`
 * does, without the fibers it forks staying on a synchronous scheduler. `make` uses it to build `services` and to close them.
 *
 * Only the effect's own fiber runs synchronously: `run` runs the tasks it
 * schedules (yields, the start of a fiber it forks) until it has an exit, or
 * until it has nothing queued because it waits on asynchronous work or on
 * another fiber. Every other fiber runs on the default scheduler, so a
 * long-lived fiber a layer forks (a busy loop, a background job) cannot keep
 * `make` from returning, and does not starve the event loop as fibers forked
 * under `Effect.runSync` do (they run on microtasks).
 *
 * `run` returns whether it ran a task, so a caller driving two of these at
 * once can tell when neither makes progress. `release` hands what the effect's
 * fiber still has queued to the default scheduler, so whatever is left running
 * carries on as it would without this.
 */
const runSynchronously = <A, E>(effect: Effect.Effect<A, E>): SynchronousRun<A, E> => {
  const base = new Scheduler.MixedScheduler();
  // Dispatchers made before the fiber's own is known: one is its, and the rest
  // belong to fibers it forked while it started.
  const held: Array<HeldDispatcher> = [];
  let started = false;
  const scheduler: Scheduler.Scheduler = {
    executionMode: "async",
    shouldYield: (fiber) => base.shouldYield(fiber),
    makeDispatcher: () => {
      if (started) return base.makeDispatcher();
      const dispatcher = new HeldDispatcher();
      held.push(dispatcher);
      return dispatcher;
    },
  };
  const fiber = Effect.runFork(effect, { scheduler });
  // Reading it makes the fiber's dispatcher if it has none yet, so it is held.
  const own = fiber.currentDispatcher;
  started = true;
  held.forEach((dispatcher) => {
    if (dispatcher !== own) dispatcher.handOver(base.makeDispatcher());
  });
  return {
    fiber,
    run: () => own instanceof HeldDispatcher && own.run(fiber),
    release: () => {
      if (own instanceof HeldDispatcher) own.handOver(base.makeDispatcher());
    },
  };
};

// -----------------------------------------------------------------------------
// JSON:API resource groups
// -----------------------------------------------------------------------------

/**
 * `response` with `no-store` merged into its `Cache-Control`: kept as
 * it is when it already has `no-store`, else with `no-store` appended.
 */
const withNoStore = (
  response: HttpServerResponse.HttpServerResponse,
): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.setHeader(
    response,
    "cache-control",
    mergeNoStore(Option.fromUndefinedOr(response.headers["cache-control"])),
  );

/**
 * Mark the response a handler is about to send `no-store`, whatever it turns
 * out to be: for the bodies that hand a credential over.
 */
const noStore: Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =
  HttpEffect.appendPreResponseHandler((_request, response) =>
    Effect.succeed(withNoStore(response)),
  );

/**
 * `Referrer-Policy: no-referrer` on whatever the handler answers, for the
 * endpoints that redeem a bearer token taken from an emailed link, so the
 * token never travels on in a `Referer`.
 */
const noReferrer: Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =
  HttpEffect.appendPreResponseHandler((_request, response) =>
    Effect.succeed(HttpServerResponse.setHeader(response, "referrer-policy", "no-referrer")),
  );

/**
 * Set a cookie on the response a JSON:API handler is about to send, so the
 * handler can still answer with its typed document. The response is marked
 * `no-store` with it, so a shared cache never replays the cookie.
 */
const setResponseCookie = (
  name: string,
  value: string,
  options: Parameters<typeof HttpServerResponse.setCookie>[3],
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  HttpEffect.appendPreResponseHandler((_request, response) =>
    HttpServerResponse.setCookie(response, name, value, options).pipe(
      Effect.map(withNoStore),
      Effect.orDie,
    ),
  );

/**
 * The attribute keys a user's `users` resource leaves out by default: the ban
 * state (`banned`, `banReason`, `banExpires`) and the SCIM provisioning keys
 * (`scimUserName`, `scimExternalId`, `scimDeactivated`) and the breached-password
 * mark (`passwordCompromised`). Server-side state the
 * account holder has no use for, which an admin reads through `/admin/users`
 * and `/user-bans`. `isAnonymous` and `role` stay visible: the client and the
 * browser `Ladder` read them.
 *
 * @since 0.9.0
 * @category constants
 */
export const CLIENT_HIDDEN_ATTRIBUTES: ReadonlyArray<string> = [
  ...BAN_ATTRIBUTES,
  PASSWORD_COMPROMISED_ATTRIBUTE,
  "scimUserName",
  "scimExternalId",
  "scimDeactivated",
];

/**
 * The attribute keys every `users` resource and user view this tier answers
 * with leaves out, except on the admin endpoints. `Http.make` provides
 * {@link AuthWebHandlerOptions.clientHiddenAttributes} here per request; the
 * exported group layers, served some other way, read the default,
 * {@link CLIENT_HIDDEN_ATTRIBUTES}.
 *
 * @since 0.9.0
 * @category services
 */
export const ClientHiddenAttributes: Context.Reference<ReadonlyArray<string>> = Context.Reference<
  ReadonlyArray<string>
>("@effect-auth/http/ClientHiddenAttributes", { defaultValue: () => CLIENT_HIDDEN_ATTRIBUTES });

/**
 * The API-key attributes that carry authority: what a key may do
 * (`permissions`), how often (`rateLimit`) and how many times (`remaining`).
 *
 * @since 0.13.0
 * @category models
 */
export type ApiKeyAuthorityAttribute = "permissions" | "remaining" | "rateLimit";

/**
 * Every {@link ApiKeyAuthorityAttribute}: pass it as
 * {@link AuthWebHandlerOptions.apiKeyClientAttributes} to let a key's owner
 * set all three.
 *
 * @since 0.13.0
 * @category constants
 */
export const API_KEY_AUTHORITY_ATTRIBUTES: ReadonlyArray<ApiKeyAuthorityAttribute> = [
  "permissions",
  "remaining",
  "rateLimit",
];

/**
 * A `Clear-Site-Data` directive
 * ([W3C Clear Site Data](https://www.w3.org/TR/clear-site-data/)).
 *
 * @since 0.13.0
 * @category models
 */
export type ClearSiteDataDirective =
  | "cache"
  | "cookies"
  | "storage"
  | "executionContexts"
  | "clientHints"
  | "*";

/**
 * What signing out (`DELETE /sessions/current`) asks the browser to clear by
 * default: its HTTP cache, cookies and storage, so authenticated pages and
 * client-side data do not outlive the session on a shared device.
 *
 * @since 0.13.0
 * @category constants
 */
export const DEFAULT_SIGN_OUT_CLEAR_SITE_DATA: ReadonlyArray<ClearSiteDataDirective> = [
  "cache",
  "cookies",
  "storage",
];

/**
 * The `Clear-Site-Data` directives signing out sends. `Http.make` provides
 * {@link AuthWebHandlerOptions.signOutClearSiteData} here per request; the
 * exported group layers, served some other way, read the default,
 * {@link DEFAULT_SIGN_OUT_CLEAR_SITE_DATA}.
 *
 * @since 0.13.0
 * @category services
 */
export const SignOutClearSiteData: Context.Reference<ReadonlyArray<ClearSiteDataDirective>> =
  Context.Reference<ReadonlyArray<ClearSiteDataDirective>>(
    "@effect-auth/http/SignOutClearSiteData",
    { defaultValue: () => DEFAULT_SIGN_OUT_CLEAR_SITE_DATA },
  );

/**
 * The `Clear-Site-Data` value for a sign-out: the configured directives, less
 * `"cookies"` (and `"*"`, narrowed to the rest) under multi-session, where the
 * device's other accounts must stay signed in. Absent when nothing is left.
 */
const signOutClearSiteDataValue = (
  directives: ReadonlyArray<ClearSiteDataDirective>,
  cfg: ResolvedCookieConfig,
): Option.Option<string> => {
  const kept = Option.isNone(cfg.multiSession)
    ? directives
    : Arr.flatMap(directives, (d): ReadonlyArray<ClearSiteDataDirective> =>
        d === "cookies"
          ? []
          : d === "*"
            ? ["cache", "storage", "executionContexts", "clientHints"]
            : [d],
      );
  const unique = Arr.dedupe(kept);
  return Arr.isReadonlyArrayNonEmpty(unique)
    ? Option.some(unique.map((d) => `"${d}"`).join(", "))
    : Option.none();
};

/** Send the sign-out's `Clear-Site-Data`, when it names anything. */
const clearSiteDataOnSignOut = (
  cfg: ResolvedCookieConfig,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  Effect.gen(function* () {
    const value = signOutClearSiteDataValue(yield* SignOutClearSiteData, cfg);
    if (Option.isNone(value)) return;
    yield* HttpEffect.appendPreResponseHandler((_request, response) =>
      Effect.succeed(HttpServerResponse.setHeader(response, "clear-site-data", value.value)),
    );
  });

/**
 * The {@link ApiKeyAuthorityAttribute}s a key's owner may set through
 * `POST /api-keys` and `PATCH /api-keys/:id`. `Http.make` provides
 * {@link AuthWebHandlerOptions.apiKeyClientAttributes} here per request; the
 * exported group layers, served some other way, read the default: none.
 *
 * @since 0.13.0
 * @category services
 */
export const ApiKeyClientAttributes: Context.Reference<ReadonlyArray<ApiKeyAuthorityAttribute>> =
  Context.Reference<ReadonlyArray<ApiKeyAuthorityAttribute>>(
    "@effect-auth/http/ApiKeyClientAttributes",
    { defaultValue: () => [] },
  );

/**
 * Fail with `403` when a key's owner sets an authority attribute the server
 * keeps for the operator, naming it: a key is never quietly broader or longer
 * lived than its owner asked for.
 */
const refuseOperatorAttributes = (attributes: {
  readonly permissions?: unknown;
  readonly remaining?: unknown;
  readonly rateLimit?: unknown;
}) =>
  Effect.gen(function* () {
    const allowed = yield* ApiKeyClientAttributes;
    const refused = Arr.filter(
      API_KEY_AUTHORITY_ATTRIBUTES,
      (key) => attributes[key] !== undefined && !Arr.contains(allowed, key),
    );
    return Arr.isReadonlyArrayNonEmpty(refused)
      ? yield* new S.Forbidden({
          message: `An API key's ${refused.join(", ")} can be set only by the server`,
        })
      : undefined;
  });

/** `user` without the attribute keys `hidden` names. */
const withoutHiddenAttributes = (user: Types.User, hidden: ReadonlyArray<string>): Types.User =>
  Arr.isReadonlyArrayEmpty(hidden)
    ? user
    : { ...user, attributes: withoutAttributes(user.attributes, hidden) };

/** `user` as a client may see it: without the {@link ClientHiddenAttributes}. */
const clientUser = (user: Types.User): Effect.Effect<Types.User> =>
  Effect.map(ClientHiddenAttributes, (hidden) => withoutHiddenAttributes(user, hidden));

/**
 * The `users` resource of a user, its `email` fields derived from
 * `identifiers`. The whole attribute bag: callers pass a {@link clientUser}
 * unless the reader is an admin.
 */
const userResource = (user: Types.User, identifiers?: ReadonlyArray<Identifier>): R.User => {
  const view = S.encodeUser(user, identifiers);
  return R.User.make({
    id: user.id,
    attributes: {
      ...(user.name !== undefined && { name: user.name }),
      ...(user.image !== undefined && { image: user.image }),
      ...(view.email !== undefined && { email: view.email }),
      ...(view.emailVerified !== undefined && { emailVerified: view.emailVerified }),
      createdAt: user.createdAt,
      updatedAt: user.updatedAt,
      attributes: user.attributes,
    },
  });
};

/**
 * {@link userResource} of the {@link clientUser}, with the user's identifiers
 * read from the store. As in {@link encodeUserView}, a failed lookup only
 * leaves the `email` fields out.
 */
const loadUserResource = (user: Types.User): Effect.Effect<R.User, never, IdentifierStore> =>
  Effect.flatMap(clientUser(user), loadAdminUserResource);

/**
 * {@link userResource} with the whole attribute bag, for the admin endpoints
 * (`/admin/users`, `/user-bans`), with the identifiers read as in
 * {@link loadUserResource}.
 */
const loadAdminUserResource = (user: Types.User): Effect.Effect<R.User, never, IdentifierStore> =>
  Effect.map(userIdentifiers(user), (list) => userResource(user, list));

/**
 * A user's identifiers, for the derived `email` fields of a user on the wire.
 * Fail-soft: a failed lookup logs a warning and reads as no identifiers.
 */
const userIdentifiers = (
  user: Types.User,
): Effect.Effect<ReadonlyArray<Identifier>, never, IdentifierStore> =>
  Effect.gen(function* () {
    const identifiers = yield* IdentifierStore;
    return yield* identifiers
      .listByUser(user.id)
      .pipe(
        Effect.catchTag("AuthError", (error) =>
          Effect.logWarning("Failed to resolve identifiers for user view", { error }).pipe(
            Effect.as<ReadonlyArray<Identifier>>([]),
          ),
        ),
      );
  });

/**
 * The `sessions` resource of a session. Its `id` is the stored id, the digest
 * of the token; every `Types.Session` the services answer carries that id, so
 * no response body ever holds the token itself.
 */
const sessionResource = (session: Types.Session): R.Session =>
  R.Session.make({
    id: session.id,
    attributes: {
      expiresAt: session.expiresAt,
      createdAt: session.createdAt,
      lastActivityAt: session.lastActivityAt,
      attributes: session.attributes,
    },
    relationships: { user: { data: R.User.ref(session.userId) } },
  });

/** The `identifiers` resource of a stored identifier. */
const identifierResource = (identifier: Identifier): R.Identifier =>
  R.Identifier.make({
    id: identifier.id,
    attributes: {
      kind: identifier.type,
      value: identifier.value,
      verified: identifier.verified,
      ...(identifier.verifiedAt !== undefined && { verifiedAt: identifier.verifiedAt }),
      createdAt: identifier.createdAt,
    },
    relationships: { user: { data: R.User.ref(identifier.userId) } },
  });

/** The id that names the session the request carries. */
const CURRENT = "current";

/** The id that names the signed-in user. */
const ME = "me";

/**
 * Clear the session cookies the way signing out always has: the session
 * cookie, the session-data cache cookie, and (multi-session) the signed-out
 * session's entry in the device list, keeping the other accounts.
 */
const clearSessionCookies = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  signedOut?: string,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  Effect.gen(function* () {
    yield* setResponseCookie(cfg.name, "", clearCookieOptions(cfg));
    if (Option.isSome(cfg.cache)) {
      yield* setResponseCookie(dataCookieName(cfg), "", clearCookieOptions(cfg));
    }
    if (Option.isSome(cfg.multiSession)) {
      const remaining = readDeviceSessionIds(request, cfg).filter((id) => id !== signedOut);
      yield* setResponseCookie(
        multiCookieName(cfg),
        remaining.join("."),
        sessionCookieOptions(cfg, DateTime.add(yield* DateTime.now, { days: 30 })),
      );
    }
  });

/** The SHA-256 digest of a token, for an id that is not a stored session's. */
const digestToken = (token: string): Effect.Effect<string> =>
  PlatformCrypto.provide(hashToken(token));

/**
 * Every id a session token may be stored under, whatever the crypto profile
 * the services were built with: this tier has no profile of its own to read.
 */
const sessionIds = (token: string): Effect.Effect<ReadonlyArray<string>> =>
  PlatformCrypto.provide(allTokenDigests(token));

/**
 * Layer implementing the `sessions` group: list, read and revoke the
 * signed-in user's sessions (see `sessionsGroup` in `HttpApi.ts`).
 */
export const sessionsGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "sessions", (handlers) =>
    handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          const sessionManager = yield* SessionService;
          const sessions = yield* sessionManager
            .listSessions(resolved.user.id)
            .pipe(Effect.catch(internalServerError));
          return Handlers.collection(sessions.map(sessionResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("get", ({ params, query, request }) =>
        Effect.gen(function* () {
          // A device's machine session may read itself.
          const { resolved, cacheHit } = yield* resolveAnySession(request, cfg);
          yield* noStore;
          const withUser = query.include?.includes("user") === true;
          if (params.id !== CURRENT && params.id !== resolved.session.id) {
            const sessionManager = yield* SessionService;
            const sessions = yield* sessionManager
              .listSessions(resolved.user.id)
              .pipe(Effect.catch(internalServerError));
            const session = sessions.find((candidate) => candidate.id === params.id);
            if (session === undefined) {
              return yield* new S.NotFound({ message: "Session not found" });
            }
            return withUser
              ? Handlers.data(sessionResource(session), {
                  included: [yield* loadUserResource(resolved.user)],
                })
              : Handlers.data(sessionResource(session));
          }
          // On a store validation (cache miss) refresh the signed cache cookie
          // so subsequent reads within `maxAge` skip the store.
          if (Option.isSome(cfg.cache) && !cacheHit) {
            const cache = cfg.cache.value;
            const value = yield* encodeSessionCacheCookie(
              resolved,
              cache,
              yield* Clock.currentTimeMillis,
              resolved.session.id,
              yield* sessionCacheGateAttributes,
            ).pipe(PlatformCrypto.provide, Effect.orDie);
            // A user holding a server-only attribute is never snapshotted.
            if (Option.isSome(value)) {
              yield* setResponseCookie(
                dataCookieName(cfg),
                value.value,
                dataCookieOptions(cfg, cache),
              );
            }
          }
          // A cache-served answer deliberately skips the store round-trip, so
          // the derived email fields are omitted there.
          const user = cacheHit
            ? userResource(yield* clientUser(resolved.user))
            : yield* loadUserResource(resolved.user);
          return withUser
            ? Handlers.data(sessionResource(resolved.session), { included: [user] })
            : Handlers.data(sessionResource(resolved.session));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const sessionManager = yield* SessionService;
          const presented = sessionIdFromRequest(request, cfg);
          const signsOut =
            params.id === CURRENT ||
            (Option.isSome(presented) &&
              Arr.contains(yield* sessionIds(presented.value), params.id));
          if (signsOut) {
            // Signing out answers 204 whether or not the session was still
            // valid: the cookies are cleared either way.
            if (Option.isSome(presented)) {
              yield* Effect.ignore(sessionManager.invalidateSession(presented.value));
            }
            yield* clearSiteDataOnSignOut(cfg);
            return yield* clearSessionCookies(request, cfg, Option.getOrUndefined(presented));
          }
          const resolved = yield* requireSession(request, cfg);
          // Signing another session out is itself a high-privilege change:
          // a stolen cookie must not be able to evict the owner.
          yield* requireRecentSignIn(
            resolved.session,
            "Confirm it's you to sign out another session",
          );
          const revoked = yield* sessionManager
            .revokeSessionById(resolved.user.id, params.id)
            .pipe(Effect.catch(internalServerError));
          // A foreign or unknown id gets the same answer (anti-enumeration).
          if (!revoked) return yield* new S.NotFound({ message: "Session not found" });
          return yield* Effect.void;
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("deleteOthers", ({ request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* requireRecentSignIn(
            resolved.session,
            "Confirm it's you to sign out your other sessions",
          );
          const sessionManager = yield* SessionService;
          yield* sessionManager
            .revokeOtherSessions(resolved.user.id, resolved.session.id)
            .pipe(Effect.catch(internalServerError));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      // Sign in: `201` with the session, or `202` when it awaits a second
      // factor or a verified address.
      .handle("create", ({ payload }) =>
        signInWith(payload.data.attributes, cfg).pipe(
          Effect.flatMap((outcome) => answerSignIn(outcome, cfg)),
          JsonApiErrors.mapHttpErrors,
        ),
      ),
  );
};

const lastIdentifier = Effect.fail(
  new S.Forbidden({ message: "Cannot delete the only identifier on an account" }),
);

/**
 * Tell an address or number it is being removed from its account, through
 * the `EmailSender` or `SmsSender` in context (awaited; nothing is sent
 * without one), so a holder who did not remove it hears of it.
 */
const notifyRemovedIdentifier = (target: Identifier) =>
  Effect.gen(function* () {
    const message = { to: target.value, purpose: "identifier-removed", params: {} } as const;
    if (target.type === "email") {
      const sender = yield* Effect.serviceOption(EmailSender);
      if (Option.isSome(sender)) yield* sender.value.send(message);
    } else if (target.type === "phone") {
      const sender = yield* Effect.serviceOption(SmsSender);
      if (Option.isSome(sender)) yield* sender.value.send(message);
    }
  }).pipe(Effect.catch(internalServerError));

/**
 * Layer implementing the `identifiers` group: list and remove the signed-in
 * user's login handles (see `identifiersGroup` in `HttpApi.ts`).
 */
export const identifiersGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "identifiers", (handlers) =>
    handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          const identifiers = yield* IdentifierStore;
          const list = yield* identifiers
            .listByUser(resolved.user.id)
            .pipe(Effect.catch(internalServerError));
          return Handlers.collection(list.map(identifierResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          yield* requireRecentSignIn(resolved.session, "Sign in again to remove a sign-in method");
          const identifiers = yield* IdentifierStore;
          const list = yield* identifiers
            .listByUser(resolved.user.id)
            .pipe(Effect.catch(internalServerError));
          // Only the owner may delete an identifier, and only their own: a
          // foreign or unknown id gets the same answer (anti-enumeration).
          const target = list.find((identifier) => identifier.id === params.id);
          if (target === undefined) {
            return yield* new S.NotFound({ message: "Identifier not found" });
          }
          // Refuse to orphan the account: the last identifier is the user's
          // only login handle.
          if (list.length === 1) {
            return yield* lastIdentifier;
          }
          yield* notifyRemovedIdentifier(target);
          yield* identifiers.delete(target.id).pipe(Effect.catch(internalServerError));
          // The check above is a read before a write: a concurrent removal of
          // the account's other identifier may have passed it too. Whichever
          // removal finds none left puts its own back.
          const remaining = yield* identifiers
            .listByUser(resolved.user.id)
            .pipe(Effect.catch(internalServerError));
          return yield* Arr.match(remaining, {
            onEmpty: () =>
              identifiers
                .create(target)
                .pipe(Effect.catch(internalServerError), Effect.andThen(lastIdentifier)),
            onNonEmpty: () => Effect.void,
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/**
 * Layer implementing the `users` group: the signed-in user's own profile
 * (see `usersGroup` in `HttpApi.ts`).
 */
export const usersGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
  signUpAttributes?: ReadonlyArray<string>,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  const allowedSignUpAttributes = signUpAttributes ?? [];

  return HttpApiBuilder.group(AuthApi, "users", (handlers) =>
    handlers
      .handle("changePassword", ({ payload, request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          const { currentPassword, newPassword, revokeOtherSessions } = payload.data.attributes;
          const emailPassword = yield* EmailPasswordService;
          yield* emailPassword
            .changePassword({
              userId: resolved.user.id,
              ...(currentPassword !== undefined && { currentPassword }),
              newPassword,
              ...(revokeOtherSessions !== undefined && { revokeOtherSessions }),
              currentSessionId: resolved.session.id,
              session: resolved.session,
            })
            .pipe(
              actingAs(resolved.session),
              Effect.catchTags({
                InvalidCredentialsError: (e) =>
                  Effect.fail(new S.BadRequest({ message: e.message, code: e.code })),
                ReauthenticationRequiredError: (e) =>
                  Effect.fail(new S.Forbidden({ message: e.message, code: e.code })),
                AuthError: (e) => internalServerError(e),
                HashingError: (e) => internalServerError(e),
                PasswordPolicyError: passwordPolicyFailure,
                ...hookFailures,
                ImpersonationForbiddenError: forbiddenFor,
              }),
            );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      // Sign up: `201` with the new session, or `202` when none was issued
      // (always, under `antiEnumeration`, so a held address answers alike).
      .handle("create", ({ payload }) =>
        signUpWith(payload.data.attributes, allowedSignUpAttributes).pipe(
          Effect.flatMap((outcome) => answerSignIn(outcome, cfg)),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          // `me` or the caller's own id; any other user is not the caller's to
          // edit, and gets the answer an unknown id would.
          if (params.id !== ME && params.id !== resolved.user.id) {
            return yield* new S.NotFound({ message: "User not found" });
          }
          const attributes = payload.data.attributes ?? {};
          const userService = yield* UserService;
          const updated = yield* userService
            .updateUser(resolved.user.id, {
              ...(attributes.name !== undefined && { name: attributes.name }),
              ...(attributes.image !== undefined && { image: attributes.image }),
            })
            .pipe(asCaller);
          return Handlers.data(yield* loadUserResource(updated));
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

// -----------------------------------------------------------------------------
// Signing in and proving an address
// -----------------------------------------------------------------------------

/** Fail with `403`, the message resolved through the message catalogue. */
const forbiddenFor = (e: { readonly code: string; readonly message: string }) =>
  resolveMessage(e.code, e.message).pipe(
    Effect.flatMap((message) => Effect.fail(new S.Forbidden({ message, code: e.code }))),
  );

/**
 * `403` when `session` is an administrator's impersonation, which may not
 * change the account's credentials or identity (`Impersonation`).
 */
const refuseWhileImpersonating = (session: Types.Session) =>
  Impersonation.assertNotImpersonating(session).pipe(
    Effect.catchTag("ImpersonationForbiddenError", forbiddenFor),
  );

/**
 * Run a service call as the caller's `session`: the session in
 * `CurrentSession`, so a service's own `Impersonation.guardCurrentSession`
 * judges the session the request arrived on, not an empty context.
 */
const actingAs =
  (session: Types.Session) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, Exclude<R, CurrentSession>> =>
    Effect.provideService(effect, CurrentSession, session);

/** Fail with `400`, the message resolved through the message catalogue. */
const badRequestFor = (e: { readonly code: string; readonly message: string }) =>
  resolveMessage(e.code, e.message).pipe(
    Effect.flatMap((message) => Effect.fail(new S.BadRequest({ message, code: e.code }))),
  );

/** A password the policy refuses: `400`, the message resolved with its parameters. */
const passwordPolicyFailure = (e: {
  readonly code: string;
  readonly message: string;
  readonly params?: Readonly<Record<string, string | number>>;
}) =>
  resolveMessage(e.code, e.message, e.params).pipe(
    Effect.flatMap((message) => Effect.fail(new S.BadRequest({ message, code: e.code }))),
  );

/**
 * The failures every hook-guarded flow can meet, as `catchTags` cases: a rate
 * limit, a locked or banned account, the captcha, pwned-password and
 * confusables plugins' refusals, and the geo-binding plugin's (which only
 * session validation meets, answered there as `401`).
 */
const hookFailures = {
  RateLimitError: (e: { readonly code: string; readonly message: string }) =>
    Effect.fail(new S.TooManyRequests({ message: e.message, code: e.code })),
  AccountLockedError: forbiddenFor,
  UserBannedError: forbiddenFor,
  SessionLimitError: forbiddenFor,
  PhishingResistantRequiredError: forbiddenFor,
  CaptchaError: badRequestFor,
  PwnedPasswordError: badRequestFor,
  ConfusableEmailError: badRequestFor,
  SessionLocationChangedError: forbiddenFor,
};

/**
 * The refusals of {@link hookFailures} other than a rate limit, all answered
 * with `refuse`: for the RFC-tier and redirect answers, which have one shape
 * for every refusal.
 */
const hookRefusals = <A, E, R>(
  refuse: (error: Cause.YieldableError) => Effect.Effect<A, E, R>,
) => ({
  AccountLockedError: refuse,
  UserBannedError: refuse,
  SessionLimitError: refuse,
  PhishingResistantRequiredError: refuse,
  CaptchaError: refuse,
  PwnedPasswordError: refuse,
  ConfusableEmailError: refuse,
  SessionLocationChangedError: refuse,
});

/** What a sign-in, sign-up or verification produced, before it is answered. */
interface SignInOutcome {
  readonly user: Types.User;
  readonly session?: Types.Session;
  /** The raw token of `session`: only ever set as a cookie or the bearer header. */
  readonly token?: string;
  readonly needsEmailVerification: boolean;
  readonly secondFactor?: SecondFactorChallenge;
  readonly rememberMe?: boolean;
  /** The method the last-login-method hint records. */
  readonly method: string;
  /** The user as the answer shows it, when the flow builds it itself (sign-up). */
  readonly userResource?: R.User;
}

/** The `201` / `200` answer for a new session. */
type SignedIn = typeof SignedInDocument.Type;

/** The `202` answer for a sign-in or sign-up that issued no session. */
type Pending = PendingDocument;

/**
 * Attach a new session to the response a JSON:API handler is about to send:
 * the cookies and, in bearer mode, the `set-auth-token` header, as
 * {@link withSessionCookie} does for a JSON body. Those headers are the only
 * places the token goes; the body names the session by its stored id.
 */
const issueSession = (
  issued: Types.IssuedSession,
  cfg: ResolvedCookieConfig,
  method?: string,
  rememberMe?: boolean,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  HttpEffect.appendPreResponseHandler((request, response) =>
    decorateSessionResponse(response, issued, cfg, method, rememberMe).pipe(
      Effect.provideService(HttpServerRequest.HttpServerRequest, request),
    ),
  );

/** The `sessions` document a new session is answered with: its user included. */
const signedIn = (
  outcome: SignInOutcome & { readonly session: Types.Session },
): Effect.Effect<SignedIn, never, IdentifierStore> =>
  Effect.map(
    outcome.userResource === undefined
      ? loadUserResource(outcome.user)
      : Effect.succeed(outcome.userResource),
    (user) =>
      Handlers.data(sessionResource(outcome.session), {
        included: [user],
        meta: { needsEmailVerification: outcome.needsEmailVerification },
      }),
  );

/**
 * Answer a sign-in or sign-up: `201` with the session when one was issued,
 * else `202` with the second-factor challenge to redeem, or with only
 * `meta.needsEmailVerification` when the address must be verified first.
 */
const answerSignIn = (
  outcome: SignInOutcome,
  cfg: ResolvedCookieConfig,
): Effect.Effect<
  SignedIn | Pending,
  never,
  IdentifierStore | HttpServerRequest.HttpServerRequest
> =>
  Effect.gen(function* () {
    const meta = { needsEmailVerification: outcome.needsEmailVerification };
    const { session, token } = outcome;
    if (session !== undefined && token !== undefined) {
      yield* issueSession({ session, token }, cfg, outcome.method, outcome.rememberMe);
      return yield* signedIn({ ...outcome, session });
    }
    if (outcome.secondFactor !== undefined) {
      // The challenge's id is the token that redeems the second factor.
      yield* noStore;
      return {
        data: R.SecondFactorChallenge.make({
          id: outcome.secondFactor.token,
          attributes: {
            expiresAt: outcome.secondFactor.expiresAt,
          },
        }),
        meta,
      };
    }
    return { meta };
  });

/** Sign in with an email address and password. */
const signInWithPassword = (
  credential: {
    readonly email: string;
    readonly password: string;
    readonly captchaToken?: string;
  },
  rememberMe?: boolean,
) =>
  Effect.gen(function* () {
    const lifecycle = yield* AuthLifecycleService;
    const result = yield* lifecycle
      .signIn({
        email: credential.email,
        password: credential.password,
        ...(credential.captchaToken !== undefined && { captchaToken: credential.captchaToken }),
        ...(rememberMe !== undefined && { rememberMe }),
      })
      .pipe(
        Effect.catchTags({
          InvalidCredentialsError: (e) =>
            Effect.fail(new S.Unauthorized({ message: e.message, code: e.code })),
          InvalidInputError: badRequestFor,
          AuthError: (e) => internalServerError(e),
          HashingError: (e) => internalServerError(e),
          EmailVerificationError: (e) => internalServerError(e),
          ...hookFailures,
        }),
      );
    return { ...result, method: "email-password" } satisfies SignInOutcome;
  });

/** Sign in with a username and password. */
const signInWithUsername = (
  credential: {
    readonly username: string;
    readonly password: string;
    readonly captchaToken?: string;
  },
  rememberMe?: boolean,
) =>
  Effect.gen(function* () {
    const username = yield* resolveUsername;
    const result = yield* username.service
      .signIn(
        definedKeys({
          username: credential.username,
          password: credential.password,
          captchaToken: credential.captchaToken,
          ...(rememberMe !== undefined && { rememberMe }),
        }),
      )
      .pipe(
        Effect.catchTags({
          UsernameError: (e) => Effect.fail(new S.Unauthorized({ message: e.message })),
          InvalidCredentialsError: (e) => Effect.fail(new S.Unauthorized({ message: e.message })),
          EmailNotVerifiedError: (e) => Effect.fail(new S.Unauthorized({ message: e.message })),
          HashingError: (e) => internalServerError(e),
          AuthError: (e) => internalServerError(e),
          ...hookFailures,
        }),
      );
    return {
      ...result,
      needsEmailVerification: false,
      method: "username",
    } satisfies SignInOutcome;
  });

/** A code or link that does not verify: `400`, uniformly (anti-enumeration). */
const invalidCode = (e: { readonly message: string }) =>
  Effect.fail(new S.BadRequest({ message: e.message }));

/** The outcome of a passwordless sign-in, which never awaits a verification. */
const passwordless =
  (method: string) =>
  (result: { readonly user: Types.User } & SessionOrChallenge): SignInOutcome => ({
    ...result,
    needsEmailVerification: false,
    method,
  });

/** Sign in with a one-time code sent by email, beside its attempt id when bound. */
const signInWithEmailOtp =
  (cfg: ResolvedCookieConfig) => (credential: { readonly email: string; readonly otp: string }) =>
    Effect.flatMap(
      Effect.zip(resolveEmailOtp, HttpServerRequest.HttpServerRequest),
      ([{ service }, request]) =>
        service
          .signIn(credential.email, credential.otp, readOtpAttempt(request, cfg, "email"))
          .pipe(
            Effect.catchTags({
              EmailOtpError: invalidCode,
              InvalidInputError: badRequestFor,
              AuthError: internalServerError,
              ...hookFailures,
            }),
            Effect.map(passwordless("email-otp")),
          ),
    );

/** Sign in with a one-time code sent by SMS, beside its attempt id when bound. */
const signInWithPhoneOtp =
  (cfg: ResolvedCookieConfig) =>
  (credential: { readonly phoneNumber: string; readonly otp: string }) =>
    Effect.flatMap(
      Effect.zip(resolvePhoneOtp, HttpServerRequest.HttpServerRequest),
      ([{ service }, request]) =>
        service
          .signIn(credential.phoneNumber, credential.otp, readOtpAttempt(request, cfg, "phone"))
          .pipe(
            Effect.catchTags({
              PhoneOtpError: invalidCode,
              InvalidInputError: badRequestFor,
              AuthError: internalServerError,
              ...hookFailures,
            }),
            Effect.map(passwordless("phone-otp")),
          ),
    );

/** Sign in with the token from a magic-link email. */
const signInWithMagicLink = (credential: { readonly token: string }) =>
  Effect.flatMap(Effect.andThen(noReferrer, resolveMagicLink), ({ service }) =>
    service.verify(credential.token).pipe(
      Effect.catchTags({
        MagicLinkError: invalidCode,
        AuthError: internalServerError,
        ...hookFailures,
      }),
      Effect.map(passwordless("magic-link")),
    ),
  );

/** Sign in as a new guest user. */
const signInAnonymously = Effect.fn("signInAnonymously")(function* () {
  const anonymous = yield* resolveAnonymous;
  const result = yield* anonymous.service.signInAnonymous().pipe(
    Effect.catchTags({
      AuthError: (e) => internalServerError(e),
      ...hookFailures,
    }),
  );
  return { ...result, needsEmailVerification: false, method: "anonymous" } satisfies SignInOutcome;
});

/** Sign in with a Google One Tap id token. */
const signInWithGoogleOneTap = (credential: { readonly idToken: string; readonly nonce: string }) =>
  Effect.gen(function* () {
    const oneTap = yield* resolveGoogleOneTap;
    const result = yield* oneTap.service.signIn(credential.idToken, credential.nonce).pipe(
      Effect.catchTags({
        GoogleOneTapError: (e) => Effect.fail(new S.Unauthorized({ message: e.message })),
        AuthError: (e) => internalServerError(e),
        ...hookFailures,
      }),
    );
    return { ...result, needsEmailVerification: false, method: "google" } satisfies SignInOutcome;
  });

/** A passkey assertion that does not verify, whatever the reason: `401`. */
const passkeyRefused = () => Effect.fail(new S.Unauthorized({ message: "Passkey sign-in failed" }));

/** Sign in with a passkey assertion for a `passkey-sign-ins` challenge. */
const signInWithPasskey = (credential: {
  readonly challenge: string;
  readonly id: string;
  readonly authenticatorData: string;
  readonly clientDataJSON: string;
  readonly signature: string;
}) =>
  Effect.flatMap(resolvePasskeySignIn, ({ service }) =>
    service
      .signIn(base64UrlDecode(credential.challenge), {
        credentialId: base64UrlDecode(credential.id),
        authenticatorData: base64UrlDecode(credential.authenticatorData),
        clientDataJSON: base64UrlDecode(credential.clientDataJSON),
        signature: base64UrlDecode(credential.signature),
      })
      .pipe(
        Effect.catchTags({
          WebAuthnVerificationError: passkeyRefused,
          CredentialNotFoundError: passkeyRefused,
          ChallengeNotFoundError: passkeyRefused,
          ChallengeExpiredError: passkeyRefused,
          AuthError: internalServerError,
          ...hookFailures,
        }),
        Effect.map(passwordless("passkey")),
      ),
  );

/** Resolve the smartcard sign-in service, or fail with 404. */
const resolveClientCertificate = resolveOptional(
  ClientCertificateSignInService,
  "Smartcard sign-in is not enabled",
);

/** A certificate that does not sign anyone in, whatever the reason: `401`. */
const certificateRefused = () =>
  Effect.fail(new S.Unauthorized({ message: "Smartcard sign-in failed" }));

/** Sign in with the smartcard certificate the proxy forwarded with the request. */
const signInWithClientCertificate = () =>
  Effect.gen(function* () {
    const { service } = yield* resolveClientCertificate;
    const request = yield* HttpServerRequest.HttpServerRequest;
    return yield* service.signIn(fromHeaders(request.headers)).pipe(
      Effect.catchTags({
        ClientCertificateError: certificateRefused,
        AuthError: internalServerError,
        ...hookFailures,
      }),
      Effect.map(passwordless("client-certificate")),
    );
  });

/** Sign in with the credential a `POST /sessions` carries. */
const signInWith = (
  { credential, rememberMe }: typeof SignInDocument.Type.data.attributes,
  cfg: ResolvedCookieConfig,
) =>
  Match.value(credential).pipe(
    Match.discriminatorsExhaustive("method")({
      password: (password) => signInWithPassword(definedKeys(password), rememberMe),
      username: (username) => signInWithUsername(definedKeys(username), rememberMe),
      "email-otp": signInWithEmailOtp(cfg),
      "phone-otp": signInWithPhoneOtp(cfg),
      "magic-link": signInWithMagicLink,
      anonymous: () => signInAnonymously(),
      "google-one-tap": signInWithGoogleOneTap,
      passkey: signInWithPasskey,
      "client-certificate": signInWithClientCertificate,
    }),
  );

// A failed second factor is a failed authentication attempt: `401`.
const secondFactorRejected = (e: { readonly message: string }) =>
  Effect.fail(new S.Unauthorized({ message: e.message }));

/** Redeem a second-factor challenge with a TOTP or backup code. */
const verifySecondFactor = (
  token: string,
  attributes: typeof SecondFactorVerificationDocument.Type.data.attributes,
) =>
  Effect.gen(function* () {
    const multiFactor = yield* resolveMultiFactor;
    const result =
      attributes.method === "totp"
        ? yield* multiFactor.service.verifyTotp(token, attributes.code).pipe(
            Effect.catchTags({
              MultiFactorError: secondFactorRejected,
              HashingError: (e) => internalServerError(e),
              AuthError: (e) => internalServerError(e),
              ...hookFailures,
            }),
          )
        : yield* multiFactor.service.verifyBackupCode(token, attributes.code).pipe(
            Effect.catchTags({
              MultiFactorError: secondFactorRejected,
              AuthError: (e) => internalServerError(e),
              ...hookFailures,
            }),
          );
    const userService = yield* UserService;
    const user = yield* userService.getUser(result.userId).pipe(Effect.catch(internalServerError));
    return {
      user,
      session: result.session,
      token: result.token,
      needsEmailVerification: false,
      method: "multi-factor",
    } satisfies SignInOutcome & Types.IssuedSession;
  });

/**
 * The user a sign-up answers with, taking `email` from the address the sign-up
 * was made with (unverified, as every address is at sign-up) rather than from
 * the identifier store. For an address held unverified by another user (see
 * `AuthLifecycleResult.identifier`) the user is a stand-in no identifier names,
 * so a store lookup would leave its `email` fields out and give the address
 * away; this builds every answer the same way.
 */
const signUpUserResource = (user: Types.User, email: string): R.User => {
  const resource = userResource(user);
  return R.User.make({
    id: resource.id,
    attributes: { ...resource.attributes, email, emailVerified: false },
  });
};

/** Sign up with an email address and password. */
const signUpWith = (payload: S.SignUpPayload, allowedAttributes: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const lifecycle = yield* AuthLifecycleService;
    const input = yield* signUpInput(payload, allowedAttributes);
    const result = yield* lifecycle.signUp(input).pipe(
      Effect.catchTags({
        AuthError: (e) => internalServerError(e),
        EmailInUseError: (e) => Effect.fail(new S.Conflict({ message: e.message, code: e.code })),
        EmailNotVerifiedError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
        HashingError: (e) => internalServerError(e),
        EmailVerificationError: (e) => internalServerError(e),
        PasswordPolicyError: passwordPolicyFailure,
        SignUpDisabledError: forbiddenFor,
        InvalidInputError: badRequestFor,
        ...hookFailures,
      }),
    );
    return {
      ...result,
      method: "email-password",
      ...(result.identifier?.type === "email" && {
        userResource: signUpUserResource(yield* clientUser(result.user), result.identifier.value),
      }),
    } satisfies SignInOutcome;
  });

/**
 * Layer implementing `POST /sessions` (sign-in) and the
 * `second-factor-challenges` group.
 */
export const secondFactorChallengesGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "second-factor-challenges", (handlers) =>
    handlers.handle("verify", ({ payload }) =>
      verifySecondFactor(
        payload.data.relationships.challenge.data.id,
        payload.data.attributes,
      ).pipe(
        Effect.flatMap((outcome) =>
          Effect.flatMap(issueSession(outcome, cfg, outcome.method, undefined), () =>
            signedIn(outcome),
          ),
        ),
        JsonApiErrors.mapHttpErrors,
      ),
    ),
  );
};

const resendTooSoon = (e: { readonly code: string; readonly message: string }) =>
  Effect.fail(new S.TooManyRequests({ message: e.message, code: e.code }));

/**
 * Layer implementing the `otp-challenges` group: send a code or a magic link.
 * A code bound to its requester (`requesterBinding`) answers its attempt id in
 * an `HttpOnly` cookie (`<name>_otp_email`, `<name>_otp_phone`), which
 * `POST /sessions` and `POST /reauthentications` read back. Pass the same
 * `config` as `sessionsGroupLayer`'s, so both name the same cookie.
 */
export const otpChallengesGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "otp-challenges", (handlers) =>
    handlers.handle("create", ({ payload }) =>
      Effect.gen(function* () {
        // Anti-enumeration: each service succeeds silently for an unknown
        // address or number; only a malformed one (400) and store and delivery
        // failures (500) surface.
        const challenge = payload.data.attributes;
        // The send gate (`beforeSendCode`, the captcha).
        const options = definedKeys({ captchaToken: challenge.captchaToken });
        return yield* Match.value(challenge).pipe(
          Match.discriminatorsExhaustive("channel")({
            email: ({ email, purpose }) =>
              Effect.flatMap(resolveEmailOtp, ({ service }) =>
                service.send(email, purpose, options).pipe(
                  Effect.flatMap(({ attemptId }) => setOtpAttemptCookie(cfg, "email", attemptId)),
                  Effect.catchTags({
                    AuthError: (e) => internalServerError(e),
                    EmailOtpError: (e) => internalServerError(e),
                    InvalidInputError: badRequestFor,
                    ResendTooSoonError: resendTooSoon,
                    ...hookFailures,
                  }),
                ),
              ),
            phone: ({ phoneNumber, purpose }) =>
              Effect.flatMap(resolvePhoneOtp, ({ service }) =>
                service.send(phoneNumber, purpose, options).pipe(
                  Effect.flatMap(({ attemptId }) => setOtpAttemptCookie(cfg, "phone", attemptId)),
                  Effect.catchTags({
                    PhoneOtpError: (e) => internalServerError(e),
                    InvalidInputError: badRequestFor,
                    AuthError: (e) => internalServerError(e),
                    ResendTooSoonError: resendTooSoon,
                    ...hookFailures,
                  }),
                ),
              ),
            "magic-link": ({ email }) =>
              Effect.flatMap(resolveMagicLink, ({ service }) =>
                service.send(email, options).pipe(
                  Effect.catchTags({
                    AuthError: (e) => internalServerError(e),
                    MagicLinkError: (e) => internalServerError(e),
                    InvalidInputError: badRequestFor,
                    ResendTooSoonError: resendTooSoon,
                    ...hookFailures,
                  }),
                ),
              ),
          }),
        );
      }).pipe(Effect.asVoid, JsonApiErrors.mapHttpErrors),
    ),
  );
};

/** Layer implementing the `email-verifications` group. */
export const emailVerificationsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "email-verifications", (handlers) =>
    handlers
      .handle("create", ({ payload }) =>
        Effect.gen(function* () {
          const identifiers = yield* IdentifierStore;
          const verification = yield* EmailVerificationService;
          const email = yield* parseEmail(payload.data.attributes.email, yield* EmailPolicy).pipe(
            Effect.catchTag("InvalidInputError", badRequestFor),
          );
          const identifier = yield* lookupIdentifier(identifiers, "email", email).pipe(
            Effect.catch(internalServerError),
          );
          // Anti-enumeration: the same answer whether or not the address has
          // an account, or is already verified, or is inside its resend
          // cooldown or past its send cap: a 429 there alone
          // would name an unverified account. The send goes off the response
          // path, so neither the mail round trip nor a vendor failure tells an
          // unverified account apart either.
          if (Option.isSome(identifier) && !identifier.value.verified) {
            yield* verification
              .resendVerification(identifier.value.userId, identifier.value.value, {
                offResponsePath: true,
              })
              .pipe(
                Effect.catchIf(isRecipientSendCapped, () => Effect.void),
                Effect.catchTags({
                  ResendTooSoonError: () => Effect.void,
                  AuthError: (e) => internalServerError(e),
                  EmailVerificationError: (e) => internalServerError(e),
                  ...hookFailures,
                }),
              );
          }
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("redeem", ({ payload, request }) =>
        Effect.gen(function* () {
          yield* noReferrer;
          const lifecycle = yield* AuthLifecycleService;
          const redemption = payload.data.attributes;
          const result = yield* (
            "token" in redemption
              ? lifecycle.verifyEmail({ token: redemption.token })
              : Effect.gen(function* () {
                  // A code entered in a session verifies only that user's
                  // address; without one (or with one no longer valid) it is
                  // bound to the address alone.
                  const requester = yield* requireSession(request, cfg).pipe(
                    Effect.map(Option.some),
                    Effect.catchTag("Unauthorized", () => Effect.succeedNone),
                  );
                  return yield* lifecycle.verifyEmailCode({
                    email: redemption.email,
                    code: redemption.code,
                    ...Option.match(requester, {
                      onNone: () => ({}),
                      onSome: ({ user }) => ({ requesterId: user.id }),
                    }),
                  });
                })
          ).pipe(
            Effect.catchTags({
              EmailVerificationError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
              UserNotFoundError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
              AuthError: (e) => internalServerError(e),
              ...hookFailures,
            }),
          );
          // `201` with the session when verification signs the user in, `202`
          // with the challenge when the second-factor gate stops it.
          if (result.session === undefined && result.secondFactor === undefined) {
            return yield* Effect.void;
          }
          return yield* answerSignIn({ ...result, method: "email-password" }, cfg);
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/** Layer implementing the `password-resets` group. */
export const passwordResetsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "password-resets",
  (handlers) =>
    handlers
      .handle("create", ({ payload }) =>
        Effect.gen(function* () {
          const passwordReset = yield* PasswordResetService;
          const { email, captchaToken } = payload.data.attributes;
          // The send gate (`beforeSendCode`, the captcha).
          yield* passwordReset.requestPasswordReset(email, definedKeys({ captchaToken })).pipe(
            Effect.catchTags({
              AuthError: (e) => internalServerError(e),
              PasswordResetError: (e) => internalServerError(e),
              InvalidInputError: badRequestFor,
              ...hookFailures,
            }),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("redeem", ({ payload }) =>
        Effect.gen(function* () {
          yield* noReferrer;
          const { token, newPassword } = payload.data.attributes;
          const passwordReset = yield* PasswordResetService;
          yield* passwordReset.resetPassword(token, newPassword).pipe(
            Effect.catchTags({
              PasswordResetError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
              AuthError: (e) => internalServerError(e),
              HashingError: (e) => internalServerError(e),
              ...hookFailures,
            }),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
);

/** Layer implementing the `google-one-tap-nonces` group. */
export const googleOneTapNoncesGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "google-one-tap-nonces",
  (handlers) =>
    handlers.handle("create", () =>
      Effect.gen(function* () {
        const oneTap = yield* resolveGoogleOneTap;
        // The single-use nonce is this caller's alone: a cached answer would
        // hand it to the next caller.
        yield* noStore;
        const nonce = yield* oneTap.service.createNonce.pipe(
          Effect.catchTags({
            GoogleOneTapError: (e) => internalServerError(e),
            AuthError: (e) => internalServerError(e),
          }),
        );
        return Handlers.data(R.GoogleOneTapNonce.make({ id: nonce, attributes: {} }));
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
);

// -----------------------------------------------------------------------------
// Account management
// -----------------------------------------------------------------------------

/**
 * Clear the signed session-data cookie on the response: after an email change
 * or a deletion, a cached snapshot would describe a user who no longer exists
 * as it says.
 */
const clearDataCookie = (cfg: ResolvedCookieConfig) =>
  Option.isNone(cfg.cache)
    ? Effect.void
    : setResponseCookie(dataCookieName(cfg), "", clearCookieOptions(cfg));

/** `409`: the user to delete is the last owner of an organization with other members. */
const lastOwnerConflict = (e: LastOrganizationOwnerError) =>
  Effect.fail(new S.Conflict({ message: e.message, code: e.code }));

/** How a redeemed account token's refusals answer: `400`, or `500` for a fault. */
const accountTokenRefusals = {
  AccountTokenError: (e: AccountTokenError) =>
    Effect.fail(new S.BadRequest({ message: e.message })),
  UserNotFoundError: (e: UserNotFoundError) =>
    Effect.fail(new S.BadRequest({ message: e.message })),
  AuthError: (e: AuthError) => internalServerError(e),
};

/** Layer implementing the `email-changes` group. */
export const emailChangesGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "email-changes", (handlers) =>
    handlers
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          const account = yield* resolveAccountManagement;
          const { newEmail, currentPassword } = payload.data.attributes;
          yield* account.service
            .requestEmailChange(
              resolved.user.id,
              newEmail,
              definedKeys({
                currentPassword,
                session: resolved.session,
              }),
            )
            .pipe(
              actingAs(resolved.session),
              Effect.catchTags({
                // Anti-enumeration: never reveal whether the target address is taken.
                EmailInUseError: () => Effect.void,
                InvalidInputError: badRequestFor,
                UserNotFoundError: () =>
                  Effect.fail(new S.Unauthorized({ message: "Not authenticated" })),
                InvalidCredentialsError: (e) =>
                  Effect.fail(new S.BadRequest({ message: e.message, code: e.code })),
                ReauthenticationRequiredError: (e) =>
                  Effect.fail(new S.Forbidden({ message: e.message, code: e.code })),
                ...hookFailures,
                AuthError: (e) => internalServerError(e),
                HashingError: (e) => internalServerError(e),
                ImpersonationForbiddenError: forbiddenFor,
              }),
            );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("redeem", ({ payload, request }) =>
        Effect.gen(function* () {
          yield* noReferrer;
          // Bound to the requester: the link alone proves nothing about the
          // account it would change.
          const account = yield* resolveAccountManagement;
          const resolved = yield* requireSession(request, cfg);
          yield* account.service
            .confirmEmailChange(payload.data.attributes.token, resolved.user.id)
            .pipe(Effect.catchTags(accountTokenRefusals));
          yield* clearDataCookie(cfg);
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/** Resolve the re-authentication service, or fail with 404. */
const resolveReauthentication = resolveOptional(
  ReauthenticationService,
  "Re-authentication is not enabled",
);

/** The proof a `POST /reauthentications` carries, as the service takes it. */
const reauthenticationProof = (
  proof: S.ReauthenticationPayload["proof"],
  emailOtpAttempt: { readonly attemptId?: string },
): ReauthenticationProof =>
  proof.method === "password"
    ? { method: "password", password: proof.password }
    : proof.method === "email-otp"
      ? { method: "email-otp", code: proof.code, ...emailOtpAttempt }
      : { method: proof.method, code: proof.code };

/**
 * Layer implementing the `reauthentications` group: the signed-in user
 * proves who they are again, and the session records it.
 */
export const reauthenticationsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "reauthentications", (handlers) =>
    handlers.handle("create", ({ payload, request }) =>
      Effect.gen(function* () {
        // A deployment without the service answers 404 before any session is read.
        const reauthentication = yield* resolveReauthentication;
        const resolved = yield* requireSession(request, cfg);
        yield* refuseWhileImpersonating(resolved.session);
        yield* reauthentication.service
          .reauthenticate(
            resolved.session,
            reauthenticationProof(
              payload.data.attributes.proof,
              readOtpAttempt(request, cfg, "email"),
            ),
          )
          .pipe(
            Effect.catchTags({
              InvalidCredentialsError: badRequestFor,
              SessionNotFoundError: () =>
                Effect.fail(new S.Unauthorized({ message: "Not authenticated" })),
              ImpersonationForbiddenError: forbiddenFor,
              InteractiveSessionRequiredError: forbiddenFor,
              ...hookFailures,
              AuthError: (e) => internalServerError(e),
              HashingError: (e) => internalServerError(e),
            }),
          );
        // The cached session data still holds the old proof.
        yield* clearDataCookie(cfg);
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
  );
};

/** Layer implementing the `account-deletions` group. */
export const accountDeletionsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "account-deletions", (handlers) =>
    handlers
      .handle("create", ({ request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          const account = yield* resolveAccountManagement;
          yield* account.service.requestAccountDeletion(resolved.user.id).pipe(
            actingAs(resolved.session),
            Effect.catchTags({
              ImpersonationForbiddenError: forbiddenFor,
              UserNotFoundError: () =>
                Effect.fail(new S.Unauthorized({ message: "Not authenticated" })),
              AuthError: (e) => internalServerError(e),
            }),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("redeem", ({ payload }) =>
        Effect.gen(function* () {
          yield* noReferrer;
          const account = yield* resolveAccountManagement;
          yield* account.service.confirmAccountDeletion(payload.data.attributes.token).pipe(
            Effect.catchTags({
              ...accountTokenRefusals,
              LastOrganizationOwnerError: lastOwnerConflict,
            }),
          );
          yield* clearDataCookie(cfg);
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/**
 * A multi-factor change the caller's password guards: a wrong password is a
 * `400`, a hashing or store fault a `500`, and a refusal from the
 * `beforeAuthenticate` plugins (lockout, rate limit, captcha) answers as it
 * does at sign-in.
 */
const passwordGuardFailures = {
  ...hookFailures,
  InvalidCredentialsError: (e: { readonly message: string }) =>
    Effect.fail(new S.BadRequest({ message: e.message })),
  HashingError: internalServerError,
  AuthError: internalServerError,
};

/** The `multi-factor-enrollments` resource: always `current`. */
const enrollmentResource = (verified: boolean): R.MultiFactorEnrollment =>
  R.MultiFactorEnrollment.make({ id: "current", attributes: { verified } });

/** Layer implementing the `multi-factor-enrollments` group. */
export const multiFactorEnrollmentsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "multi-factor-enrollments", (handlers) =>
    handlers
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          const multiFactor = yield* resolveMultiFactor;
          // The answer carries the TOTP secret and backup codes.
          yield* noStore;
          const enrolled = yield* multiFactor.service
            .enable(resolved.user.id, payload.data.attributes.password)
            .pipe(
              actingAs(resolved.session),
              Effect.catchTags({
                ...passwordGuardFailures,
                MultiFactorAlreadyEnabledError: (e) =>
                  Effect.fail(new S.BadRequest({ message: e.message })),
                MultiFactorError: (e) => internalServerError(e),
                UserNotFoundError: (e) => internalServerError(e),
                ImpersonationForbiddenError: forbiddenFor,
                UnverifiedAccountError: forbiddenFor,
              }),
            );
          // The secret and backup codes are shown this once, in `meta`.
          return Handlers.data(enrollmentResource(false), {
            meta: {
              secret: enrolled.secret,
              totpUri: enrolled.totpUri,
              backupCodes: enrolled.backupCodes,
            },
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("confirm", ({ payload, request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          const multiFactor = yield* resolveMultiFactor;
          yield* multiFactor.service
            .confirmEnable(resolved.user.id, payload.data.attributes.code)
            .pipe(
              actingAs(resolved.session),
              Effect.catchTags({
                ...hookFailures,
                MultiFactorError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
                MultiFactorAlreadyEnabledError: (e) =>
                  Effect.fail(new S.BadRequest({ message: e.message })),
                HashingError: (e) => internalServerError(e),
                AuthError: (e) => internalServerError(e),
                ImpersonationForbiddenError: forbiddenFor,
              }),
            );
          return Handlers.data(enrollmentResource(true));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("remove", ({ payload, request }) =>
        Effect.gen(function* () {
          const resolved = yield* requireSession(request, cfg);
          yield* refuseWhileImpersonating(resolved.session);
          const multiFactor = yield* resolveMultiFactor;
          yield* multiFactor.service.disable(resolved.user.id, payload.meta.password).pipe(
            actingAs(resolved.session),
            Effect.catchTags({
              ...passwordGuardFailures,
              ImpersonationForbiddenError: forbiddenFor,
            }),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/** Layer implementing the `backup-code-sets` group. */
export const backupCodeSetsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "backup-code-sets", (handlers) =>
    handlers.handle("create", ({ payload, request }) =>
      Effect.gen(function* () {
        // The answer carries the new backup codes.
        yield* noStore;
        const resolved = yield* requireSession(request, cfg);
        yield* refuseWhileImpersonating(resolved.session);
        const multiFactor = yield* resolveMultiFactor;
        const backupCodes = yield* multiFactor.service
          .regenerateBackupCodes(resolved.user.id, payload.data.attributes.password)
          .pipe(
            actingAs(resolved.session),
            Effect.catchTags({
              MultiFactorError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
              ...passwordGuardFailures,
              ImpersonationForbiddenError: forbiddenFor,
            }),
          );
        // The codes are shown this once, in `meta`.
        return Handlers.data(R.BackupCodeSet.make({ id: resolved.user.id, attributes: {} }), {
          meta: { backupCodes },
        });
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
  );
};

/**
 * Fail an organization operation the way its endpoint answers a refusal:
 * the service's `OrganizationError` as `refuse` builds it, an `AuthError` as
 * a `500`.
 */
const organizationRefusal =
  <F>(refuse: (message: string) => F) =>
  <A, R>(
    self: Effect.Effect<A, OrganizationError | AuthError, R>,
  ): Effect.Effect<A, F | S.InternalServerError, R> =>
    self.pipe(
      Effect.catchTags({
        OrganizationError: (e) => Effect.fail(refuse(e.message)),
        AuthError: (e) => internalServerError(e),
      }),
    );

/** A refused organization operation, answered `403`. */
const refusedForbidden = organizationRefusal((message) => new S.Forbidden({ message }));

/** A refused organization operation, answered `400`. */
const refusedBadRequest = organizationRefusal((message) => new S.BadRequest({ message }));

/**
 * An invitation send (`inviteMember`, `resendInvitation`): inside the resend
 * cooldown a `429`, any other refusal a `403`.
 */
const refusedInvitationSend = <A, R>(
  self: Effect.Effect<A, OrganizationError | ResendTooSoonError | AuthError, R>,
): Effect.Effect<A, S.Forbidden | S.TooManyRequests | S.InternalServerError, R> =>
  self.pipe(
    Effect.catchTags({
      ResendTooSoonError: (e) =>
        Effect.fail(new S.TooManyRequests({ message: e.message, code: e.code })),
      OrganizationError: (e) => Effect.fail(new S.Forbidden({ message: e.message })),
      AuthError: (e) => internalServerError(e),
    }),
  );

/** A store (or hook) failure, answered `500`. */
const storeFailure = <A, E extends Cause.YieldableError, R>(
  self: Effect.Effect<A, E, R>,
): Effect.Effect<A, S.InternalServerError, R> => Effect.catch(self, internalServerError);

/**
 * The organization service and the signed-in actor's id: `404` when
 * organizations are not enabled, `401` when the request carries no session.
 */
const organizationActor = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Effect.gen(function* () {
    const org = yield* resolveOrganization;
    const resolved = yield* requireSession(request, cfg);
    return { org: org.service, actorId: resolved.user.id, resolved };
  });

/** The organization service as the signed-in actor sees it, and the actor's id. */
type OrganizationOperation<A> = (
  org: typeof OrganizationService.Service,
  actorId: string,
) => Effect.Effect<A, OrganizationError | AuthError>;

/**
 * Run `operation` as the signed-in actor: `404` when organizations are not
 * enabled, `401` without a session, `403` when the service refuses.
 */
const asOrganizationActor = <A>(
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  operation: OrganizationOperation<A>,
) =>
  Effect.flatMap(organizationActor(request, cfg), ({ org, actorId }) =>
    refusedForbidden(operation(org, actorId)),
  );

/**
 * How an item group reads its record by the URL's id: as the signed-in actor,
 * the service and the record `lookup` finds, `403` when the lookup is refused.
 * An id that names no record fails with `refusal`, the error the operation
 * gives a stranger (`missingPermission` of the permission it needs, or
 * `notAMember` for a member-only read), and the operation checks that
 * permission before anything else. So an unknown id, another tenant's record
 * and a member without the permission get the same `403` and body.
 */
const organizationTarget =
  <A>(
    cfg: ResolvedCookieConfig,
    lookup: (
      org: typeof OrganizationService.Service,
      id: string,
    ) => Effect.Effect<Option.Option<A>, OrganizationError | AuthError>,
  ) =>
  (request: HttpServerRequest.HttpServerRequest, id: string, refusal: OrganizationError) =>
    Effect.gen(function* () {
      const { org, actorId } = yield* organizationActor(request, cfg);
      const target = yield* refusedForbidden(
        Effect.flatMap(
          lookup(org, id),
          Option.match({
            onNone: () => Effect.fail(refusal),
            onSome: Effect.succeed,
          }),
        ),
      );
      return { org, actorId, target };
    });

/** The device's session token whose hash is the listed device-session `id`. */
const deviceTokenFor = (
  tokens: ReadonlyArray<string>,
  id: string,
): Effect.Effect<Option.Option<string>> =>
  Effect.map(Effect.forEach(tokens, sessionIds, { concurrency: "unbounded" }), (digests) =>
    Arr.findFirst(tokens, (_, i) => Arr.contains(digests[i] ?? [], id)),
  );

/**
 * Layer implementing the `device-sessions` group: the accounts signed in on
 * this device (see `deviceSessionsGroup` in `HttpApi.ts`). The device's
 * cookies hold the session tokens; the wire carries only their hashes.
 */
export const deviceSessionsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);

  /**
   * The session tokens this device holds (its device list, then the active
   * session when the list lacks it), and the active one; `404` when
   * multi-session is off.
   */
  const deviceTokens = (request: HttpServerRequest.HttpServerRequest) =>
    Effect.gen(function* () {
      if (Option.isNone(cfg.multiSession)) {
        return yield* new S.NotFound({ message: "Multi-session is not enabled" });
      }
      // The device's own sessions, validated here rather than in `resolveSession`.
      yield* noStore;
      const active = sessionIdFromRequest(request, cfg);
      const listed = readDeviceSessionIds(request, cfg);
      const tokens = Arr.dedupe(Option.isNone(active) ? listed : [...listed, active.value]);
      return { active, tokens };
    });

  return HttpApiBuilder.group(AuthApi, "device-sessions", (handlers) =>
    handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const { active, tokens } = yield* deviceTokens(request);
          const activeIds = Option.isNone(active) ? [] : yield* sessionIds(active.value);
          const sessionManager = yield* SessionService;
          const validated = Arr.getSomes(
            yield* Effect.forEach(
              tokens,
              // A token that no longer validates is left out; a store fault
              // is a 500, not a shorter list.
              (token) =>
                sessionManager.validateSession(token).pipe(
                  Effect.map((result) => ({ token, validated: result })),
                  Effect.asSome,
                  Effect.catch(sessionValidationFailure),
                  Effect.catchTags({
                    Unauthorized: () => Effect.succeedNone,
                    AuthError: internalServerError,
                  }),
                ),
              { concurrency: 1 },
            ),
          );
          const reissues = Arr.flatMap(validated, ({ token, validated: { reissued } }) =>
            reissued === undefined ? [] : [{ presented: token, issued: reissued }],
          );
          if (Arr.isArrayNonEmpty(reissues)) yield* reissueSessionCredentials(cfg, reissues);
          const valid = validated.map(({ validated: { session, user } }) => ({ session, user }));
          const users = yield* Effect.forEach(
            Arr.dedupeWith(
              valid.map(({ user }) => user),
              (a, b) => a.id === b.id,
            ),
            loadUserResource,
            { concurrency: 1 },
          );
          return Handlers.collection(
            valid.map(({ session }) =>
              R.DeviceSession.make({
                id: session.id,
                attributes: {
                  active: Arr.contains(activeIds, session.id),
                  expiresAt: session.expiresAt,
                  createdAt: session.createdAt,
                  lastActivityAt: session.lastActivityAt,
                  attributes: session.attributes,
                },
                relationships: { user: { data: R.User.ref(session.userId) } },
              }),
            ),
            { included: users },
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("setActive", ({ payload, request }) =>
        Effect.gen(function* () {
          const { tokens } = yield* deviceTokens(request);
          const target = payload.data;
          if (target === null) {
            return yield* new S.BadRequest({
              message:
                "Name the device session to switch to; sign out with DELETE /sessions/current",
            });
          }
          const token = yield* deviceTokenFor(tokens, target.id);
          if (Option.isNone(token)) {
            return yield* new S.BadRequest({ message: "Session is not on this device" });
          }
          const sessionManager = yield* SessionService;
          const resolved = yield* sessionManager.validateSession(token.value).pipe(
            Effect.catch(sessionValidationFailure),
            Effect.catchTags({
              Unauthorized: () =>
                Effect.fail(new S.BadRequest({ message: "Invalid or expired session" })),
              AuthError: internalServerError,
            }),
          );
          // A credential reissued as it was read is the one to switch to.
          const active = resolved.reissued ?? { session: resolved.session, token: token.value };
          if (resolved.reissued !== undefined) {
            yield* reissueSessionCredentials(cfg, [
              { presented: token.value, issued: resolved.reissued },
            ]);
          }
          yield* setResponseCookie(
            cfg.name,
            active.token,
            sessionCookieOptions(cfg, active.session.expiresAt),
          );
          // The cached session data describes the previous account.
          return yield* Option.isNone(cfg.cache)
            ? Effect.void
            : setResponseCookie(dataCookieName(cfg), "", clearCookieOptions(cfg));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { active, tokens } = yield* deviceTokens(request);
          const token = yield* deviceTokenFor(tokens, params.id);
          if (Option.isNone(token)) {
            return yield* new S.NotFound({ message: "Session is not on this device" });
          }
          const sessionManager = yield* SessionService;
          yield* storeFailure(sessionManager.invalidateSession(token.value));
          if (Option.contains(active, token.value)) {
            // Signing out the active account clears the session cookies and
            // drops it from the device list.
            return yield* clearSessionCookies(request, cfg, token.value);
          }
          return yield* setResponseCookie(
            multiCookieName(cfg),
            readDeviceSessionIds(request, cfg)
              .filter((id) => id !== token.value)
              .join("."),
            sessionCookieOptions(cfg, DateTime.add(yield* DateTime.now, { days: 30 })),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/**
 * Layer implementing the `organizations` group: the signed-in user's
 * organizations, the session's active one, and each organization's members
 * and invitations (see `organizationsGroup` in `HttpApi.ts`).
 */
export const organizationsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  const actor = (request: HttpServerRequest.HttpServerRequest) => organizationActor(request, cfg);

  /**
   * The organization `id` names with its members, as the signed-in actor: a
   * member's read. A stranger and an unknown id both answer the same
   * `403`, as the domain, role and team listings do.
   */
  const fullOrganization = (request: HttpServerRequest.HttpServerRequest, id: string) =>
    asOrganizationActor(request, cfg, (org, actorId) => org.getFullOrganization(actorId, id));

  return HttpApiBuilder.group(AuthApi, "organizations", (handlers) =>
    handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const organizations = yield* storeFailure(org.listOrganizations(resolved.user.id));
          return Handlers.collection(organizations.map(organizationResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const { name, slug, logo, metadata } = payload.data.attributes;
          const created = yield* refusedBadRequest(
            org.createOrganization(resolved.user.id, {
              name,
              slug,
              ...(logo !== undefined && { logo }),
              ...(metadata !== undefined && { metadata }),
            }),
          );
          return Handlers.data(organizationResource(created));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("setActive", ({ payload, request }) =>
        Effect.gen(function* () {
          const { org, actorId, resolved } = yield* actor(request);
          const organizationId = payload.data?.id ?? null;
          // Only an organization the actor is an active member of: a
          // stranger, a deactivated member and an unknown id get the same
          // `403`. Clearing it needs no check.
          if (organizationId !== null) {
            yield* refusedForbidden(org.requireMembership(actorId, organizationId));
          }
          const sessionManager = yield* SessionService;
          yield* sessionManager
            .setSessionAttributes(resolved.session.id, { activeOrganizationId: organizationId })
            .pipe(
              Effect.catchTags({
                SessionNotFoundError: (e) => internalServerError(e),
                AuthError: (e) => internalServerError(e),
              }),
            );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("get", ({ params, request }) =>
        Effect.gen(function* () {
          const full = yield* fullOrganization(request, params.id);
          return Handlers.data(organizationResource(full.organization));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const { defaultRole, ...fields } = payload.data.attributes ?? {};
          const updates = {
            ...(fields.name !== undefined && { name: fields.name }),
            ...(fields.slug !== undefined && { slug: fields.slug }),
            ...(fields.logo !== undefined && { logo: fields.logo }),
            ...(fields.metadata !== undefined && { metadata: fields.metadata }),
            ...(fields.jitProvisioning !== undefined && {
              jitProvisioning: fields.jitProvisioning,
            }),
          };
          // `defaultRole` alone needs only `role:manage`; anything else (or
          // nothing at all) goes through `organization:update` first.
          const updated =
            defaultRole === undefined ||
            Arr.some(
              [fields.name, fields.slug, fields.logo, fields.metadata, fields.jitProvisioning],
              P.isNotUndefined,
            )
              ? yield* refusedForbidden(
                  org.updateOrganization(resolved.user.id, params.id, updates),
                )
              : undefined;
          const organization =
            defaultRole === undefined
              ? updated
              : yield* refusedForbidden(
                  org.setDefaultRole(resolved.user.id, params.id, defaultRole),
                );
          if (organization === undefined) {
            return yield* new S.NotFound({ message: "Organization not found" });
          }
          return Handlers.data(organizationResource(organization));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          yield* refusedForbidden(org.deleteOrganization(resolved.user.id, params.id));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listMembers", ({ params, request }) =>
        Effect.gen(function* () {
          const full = yield* fullOrganization(request, params.id);
          return Handlers.collection(full.members.map(memberResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("addMember", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const member = yield* refusedForbidden(
            org.addMember(
              resolved.user.id,
              params.id,
              payload.data.relationships.user.data.id,
              payload.data.attributes?.role,
            ),
          );
          return Handlers.data(memberResource(member));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listInvitations", ({ params, request }) =>
        // `invitation:create`, as `invite` takes: a stranger, a member
        // without it and an unknown id all answer the same `403`.
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.listInvitations(actorId, params.id),
        ).pipe(
          Effect.map((invitations) => Handlers.collection(invitations.map(invitationResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("invite", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { org, resolved } = yield* actor(request);
          const invitation = yield* refusedInvitationSend(
            org.inviteMember(resolved.user.id, params.id, payload.data.attributes),
          );
          return Handlers.data(invitationResource(invitation));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listDomains", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.listDomains(actorId, params.id),
        ).pipe(
          Effect.map((domains) => Handlers.collection(domains.map(domainResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("addDomain", ({ params, payload, request }) =>
        // The payload admits only the `dns` strategy, so the domain is
        // all there is to pass on.
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.addDomain(actorId, params.id, { domain: payload.data.attributes.domain }),
        ).pipe(
          Effect.map((domain) => Handlers.data(domainResource(domain))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("listRoles", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.listOrgRoles(actorId, params.id),
        ).pipe(
          Effect.map((roles) => Handlers.collection(roles.map(orgRoleResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("createRole", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { org, actorId } = yield* actor(request);
          const { role, permissions } = payload.data.attributes;
          yield* refusedForbidden(org.requirePermission(actorId, params.id, "role:manage"));
          // A create never replaces: an existing definition is changed through
          // its own resource.
          const defined = yield* refusedForbidden(org.listOrgRoles(actorId, params.id));
          if (Arr.some(defined, (definition) => definition.role === role)) {
            return yield* new S.Conflict({
              message: `Role '${role}' is already defined; change it with PATCH /organization-roles/:id`,
            });
          }
          const created = yield* refusedForbidden(
            org.upsertOrgRole(actorId, params.id, { role, permissions }),
          );
          return Handlers.data(orgRoleResource(created));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listTeams", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) => org.listTeams(actorId, params.id)).pipe(
          Effect.map((teams) => Handlers.collection(teams.map(teamResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("createTeam", ({ params, payload, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.createTeam(actorId, params.id, { name: payload.data.attributes.name }),
        ).pipe(
          Effect.map((team) => Handlers.data(teamResource(team))),
          JsonApiErrors.mapHttpErrors,
        ),
      ),
  );
};

/** Whether a membership is active (`status` absent reads as active). */
const memberStatus = (member: Member): "active" | "inactive" => member.status ?? "active";

/**
 * Layer implementing the `organization-members` group: one membership, by its
 * stored id (see `organizationMembersGroup` in `HttpApi.ts`).
 */
export const organizationMembersGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);

  const target = organizationTarget(cfg, (org, id) => org.getMemberById(id));

  return HttpApiBuilder.group(AuthApi, "organization-members", (handlers) =>
    handlers
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const {
            org,
            actorId,
            target: member,
          } = yield* target(request, params.id, missingPermission("member:update"));
          const { role, status } = payload.data.attributes ?? {};
          const { organizationId, userId } = member;
          // Reactivate before a role change (an inactive member's role is not
          // editable), deactivate after one (so the new role is the one kept).
          const reactivated =
            status === "active" && memberStatus(member) === "inactive"
              ? yield* refusedForbidden(org.reactivateMember(actorId, organizationId, userId))
              : member;
          const reassigned =
            role === undefined
              ? reactivated
              : yield* refusedForbidden(
                  org.updateMemberRole(actorId, organizationId, userId, role),
                );
          const deactivates = status === "inactive" && memberStatus(reassigned) === "active";
          if (!deactivates && reassigned === member) {
            // Nothing changes; the answer still needs the permission a change would.
            yield* refusedForbidden(
              org.requirePermission(actorId, organizationId, "member:update"),
            );
          }
          const settled = deactivates
            ? yield* refusedForbidden(org.deactivateMember(actorId, organizationId, userId))
            : reassigned;
          return Handlers.data(memberResource(settled));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const {
            org,
            actorId,
            target: member,
          } = yield* target(request, params.id, missingPermission("member:delete"));
          // Your own membership: leaving, which needs no permission.
          yield* refusedForbidden(
            member.userId === actorId
              ? org.leaveOrganization(actorId, member.organizationId)
              : org.removeMember(actorId, member.organizationId, member.userId),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listTeams", ({ params, request }) =>
        Effect.gen(function* () {
          const { org, actorId, target: member } = yield* target(request, params.id, notAMember());
          const teams = yield* refusedForbidden(
            org.listTeamsForMember(actorId, member.organizationId, member.userId),
          );
          return Handlers.collection(teams.map(teamResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/**
 * Layer implementing the `organization-domains` group: one domain claim, by
 * id, and the operator's attestation, lookup and release (see
 * `organizationDomainsGroup` in `HttpApi.ts`).
 */
export const organizationDomainsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  const target = organizationTarget(cfg, (org, id) => org.getDomainById(id));
  const manage = (request: HttpServerRequest.HttpServerRequest, id: string) =>
    target(request, id, missingPermission("domain:manage"));

  return HttpApiBuilder.group(AuthApi, "organization-domains", (handlers) =>
    handlers
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { org, actorId, target: domain } = yield* manage(request, params.id);
          yield* refusedForbidden(org.removeDomain(actorId, domain.organizationId, domain.id));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("verify", ({ params, request }) =>
        Effect.gen(function* () {
          const { org, actorId, target: domain } = yield* manage(request, params.id);
          const verified = yield* refusedForbidden(
            org.verifyDomain(actorId, domain.organizationId, domain.id),
          );
          return Handlers.data(domainResource(verified));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      // The operator's attestation: gated on `isAdmin`, never on an
      // organization permission, like SSO connection registration. The admin
      // is recorded as the claim's attester.
      .handle("attest", ({ payload, request }) =>
        Effect.gen(function* () {
          const admin = yield* requireAdminCaller(request, cfg);
          const org = yield* resolveOrganization;
          const attested = yield* refusedBadRequest(
            org.service.attestDomain(
              payload.data.relationships.organization.data.id,
              payload.data.attributes.domain,
              { attestedBy: admin.id },
            ),
          );
          return Handlers.data(operatorDomainResource(attested));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      // The operator's lookup of every organization's claim on a domain,
      // gated as the attestation is, before the domain is read.
      .handle("lookup", ({ query, request }) =>
        Effect.gen(function* () {
          yield* requireAdminCaller(request, cfg);
          const org = yield* resolveOrganization;
          const claims = yield* refusedBadRequest(
            org.service.listDomainClaims(query.filter?.domain ?? ""),
          );
          return Handlers.collection(claims.map(operatorDomainResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      // The operator's release of any organization's claim, gated as
      // the attestation is. The admin check comes first, so a non-admin never
      // learns whether an id names a claim.
      .handle("release", ({ params, request }) =>
        Effect.gen(function* () {
          yield* requireAdminCaller(request, cfg);
          const org = yield* resolveOrganization;
          const found = yield* refusedBadRequest(org.service.getDomainById(params.id));
          if (Option.isNone(found)) return yield* new S.NotFound({ message: "Domain not found" });
          const claim = found.value;
          return yield* refusedBadRequest(
            org.service.releaseDomain(claim.organizationId, claim.domain),
          ).pipe(Effect.asVoid);
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/**
 * Layer implementing the `organization-roles` group: one custom role
 * definition, by its stored id (see `organizationRolesGroup` in `HttpApi.ts`).
 */
export const organizationRolesGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  const lookup = organizationTarget(cfg, (org, id) => org.getOrgRoleById(id));
  const target = (request: HttpServerRequest.HttpServerRequest, id: string) =>
    lookup(request, id, missingPermission("role:manage"));

  return HttpApiBuilder.group(AuthApi, "organization-roles", (handlers) =>
    handlers
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { org, actorId, target: definition } = yield* target(request, params.id);
          const permissions = payload.data.attributes?.permissions;
          if (permissions === undefined) {
            // Nothing changes; the answer still needs the permission a change would.
            yield* refusedForbidden(
              org.requirePermission(actorId, definition.organizationId, "role:manage"),
            );
            return Handlers.data(orgRoleResource(definition));
          }
          const updated = yield* refusedForbidden(
            org.upsertOrgRole(actorId, definition.organizationId, {
              role: definition.role,
              permissions,
            }),
          );
          return Handlers.data(orgRoleResource(updated));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { org, actorId, target: definition } = yield* target(request, params.id);
          yield* refusedForbidden(
            org.deleteOrgRole(actorId, definition.organizationId, definition.role),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/**
 * Layer implementing the `teams` group: one team and its memberships (see
 * `teamsGroup` in `HttpApi.ts`).
 */
export const teamsGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "teams", (handlers) =>
    handlers
      .handle("update", ({ params, payload, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) => {
          const name = payload.data.attributes?.name;
          return org.updateTeam(actorId, params.id, { ...(name !== undefined && { name }) });
        }).pipe(
          Effect.map((team) => Handlers.data(teamResource(team))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("delete", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.deleteTeam(actorId, params.id),
        ).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("listMembers", ({ params, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.listTeamMembers(actorId, params.id),
        ).pipe(
          Effect.map((members) => Handlers.collection(members.map(teamMemberResource))),
          JsonApiErrors.mapHttpErrors,
        ),
      )
      .handle("addMember", ({ params, payload, request }) =>
        asOrganizationActor(request, cfg, (org, actorId) =>
          org.addTeamMember(actorId, params.id, payload.data.relationships.user.data.id),
        ).pipe(
          Effect.map((member) => Handlers.data(teamMemberResource(member))),
          JsonApiErrors.mapHttpErrors,
        ),
      ),
  );
};

/**
 * Layer implementing the `team-members` group: one team membership, by its
 * stored id (see `teamMembersGroup` in `HttpApi.ts`).
 */
export const teamMembersGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const target = organizationTarget(resolveCookieConfig(config, multiSession), (org, id) =>
    org.getTeamMemberById(id),
  );

  return HttpApiBuilder.group(AuthApi, "team-members", (handlers) =>
    handlers.handle("delete", ({ params, request }) =>
      Effect.gen(function* () {
        const {
          org,
          actorId,
          target: member,
        } = yield* target(request, params.id, missingPermission("team:manage-members"));
        yield* refusedForbidden(org.removeTeamMember(actorId, member.teamId, member.userId));
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
  );
};

/**
 * Layer implementing the `invitations` group: the caller's own pending
 * invitations, an invitation's status transitions and re-deliveries (see
 * `invitationsGroup` in `HttpApi.ts`).
 */
export const invitationsGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const cfg = resolveCookieConfig(config, multiSession);
  const actor = (request: HttpServerRequest.HttpServerRequest) => organizationActor(request, cfg);

  return HttpApiBuilder.group(AuthApi, "invitations", (handlers) =>
    handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          // Only the caller's own verified addresses; `invitationResource`
          // never carries the token digest.
          const { org, actorId } = yield* actor(request);
          const invitations = yield* storeFailure(org.listInvitationsForUser(actorId));
          return Handlers.collection(invitations.map(invitationResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          yield* noReferrer;
          const { org, actorId, resolved } = yield* actor(request);
          // Without the emailed token, the service takes a verified matching
          // address as the proof.
          const { status, token } = payload.data.attributes ?? {};
          const answer = { invitationId: params.id, token };
          if (status === "accepted") {
            const { member, invitation } = yield* refusedBadRequest(
              org.acceptInvitation(
                actorId,
                definedKeys({ ...answer, currentSessionId: resolved.session.id }),
              ),
            );
            return Handlers.data(invitationResource(invitation), {
              meta: { membership: memberResource(member) },
            });
          }
          if (status === "rejected") {
            const rejected = yield* refusedBadRequest(
              org.rejectInvitation(actorId, definedKeys(answer)),
            );
            return Handlers.data(invitationResource(rejected));
          }
          if (status === "canceled") {
            const canceled = yield* refusedForbidden(org.cancelInvitation(actorId, params.id));
            return Handlers.data(invitationResource(canceled));
          }
          return yield* new S.BadRequest({
            message: "An invitation's status can move only to accepted, rejected or canceled",
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("deliver", ({ params, request }) =>
        Effect.gen(function* () {
          const { org, actorId } = yield* actor(request);
          const invitation = yield* refusedInvitationSend(org.resendInvitation(actorId, params.id));
          return Handlers.data(invitationResource(invitation));
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

// -----------------------------------------------------------------------------
// Admin, impersonation, API keys, OAuth clients, SSO, JWTs and device approval
// (slice 5)
// -----------------------------------------------------------------------------

// The service inputs below leave an optional key out rather than set it to
// `undefined` (`exactOptionalPropertyTypes`), so each is built field by field.

/** `GET /admin/users`' query as the admin service's listing query. */
const listUsersQuery = (query: {
  readonly page?: { readonly offset?: number; readonly limit?: number };
  readonly filter?: { readonly email?: string };
}): ListUsersQuery => ({
  ...(query.page?.limit !== undefined && { limit: query.page.limit }),
  ...(query.page?.offset !== undefined && { offset: query.page.offset }),
  ...(query.filter?.email !== undefined && { searchEmail: query.filter.email }),
});

/** A ban's `reason` and `expiresIn`, as the admin service's ban options. */
const banOptions = (attributes: {
  readonly reason?: string;
  readonly expiresIn?: number;
}): BanUserOptions => ({
  ...(attributes.reason !== undefined && { reason: attributes.reason }),
  ...(attributes.expiresIn !== undefined && { expiresIn: attributes.expiresIn }),
});

/** The settings an API key's create and update share: its name, grants and limits. */
const apiKeySettings = (a: S.ApiKeyUpdatePayload) => ({
  ...(a.name !== undefined && { name: a.name }),
  ...(a.permissions !== undefined && { permissions: a.permissions }),
  ...(a.metadata !== undefined && { metadata: a.metadata }),
  ...(a.remaining !== undefined && { remaining: a.remaining }),
  ...(a.rateLimit !== undefined && { rateLimit: a.rateLimit }),
});

/** The settings of `POST /api-keys`, as the API-key service's create options. */
const apiKeyCreateOptions = (a: S.ApiKeyCreatePayload): ApiKeyCreateOptions => ({
  ...apiKeySettings(a),
  ...(a.prefix !== undefined && { prefix: a.prefix }),
  ...(a.expiresIn !== undefined && { expiresIn: a.expiresIn }),
});

/** The attributes of `PATCH /api-keys/:id`, as the API-key service's update. */
const apiKeyUpdate = (a: S.ApiKeyUpdatePayload): ApiKeyUpdate => ({
  ...apiKeySettings(a),
  ...(a.enabled !== undefined && { enabled: a.enabled }),
  ...(a.expiresAt !== undefined && { expiresAt: DateTime.makeUnsafe(a.expiresAt) }),
});

/** The attributes of `POST /oauth-clients`, as the provider's registration input. */
const oauthClientInput = (a: {
  readonly name: string;
  readonly redirectUris: ReadonlyArray<string>;
  readonly clientType?: "web" | "native";
  readonly skipConsent?: boolean;
  readonly metadata?: Types.Attributes;
}): RegisterOidcClientInput => ({
  name: a.name,
  redirectUris: a.redirectUris,
  ...(a.clientType !== undefined && { type: a.clientType }),
  ...(a.skipConsent !== undefined && { skipConsent: a.skipConsent }),
  ...(a.metadata !== undefined && { metadata: a.metadata }),
});

/** The attributes of `PATCH /oauth-clients/:id`, as the provider's client update. */
const oauthClientUpdate = (a: S.OidcClientUpdatePayload): UpdateOidcClientInput => ({
  ...(a.name !== undefined && { name: a.name }),
  ...(a.redirectUris !== undefined && { redirectUris: a.redirectUris }),
  ...(a.skipConsent !== undefined && { skipConsent: a.skipConsent }),
  ...(a.disabled !== undefined && { disabled: a.disabled }),
  ...(a.metadata !== undefined && { metadata: a.metadata }),
});

/** A SAML registration document's attributes, as the SSO service's input. */
const samlRegistration = (
  p: S.SsoRegisterSamlAttributes,
  organizationId?: string,
): RegisterSamlProviderInput => ({
  ...samlConnection(definedKeys(p)),
  ...(organizationId !== undefined && { organizationId }),
});

/** An OIDC registration document's attributes, as the SSO service's input. */
const oidcRegistration = (
  p: S.SsoRegisterOidcAttributes,
  organizationId?: string,
): RegisterProviderInput => ({
  issuer: p.issuer,
  domain: p.domain,
  clientId: p.clientId,
  clientSecret: p.clientSecret,
  redirectUri: p.redirectUri,
  ...(p.discover !== undefined && { discover: p.discover }),
  ...(p.authorizationEndpoint !== undefined && {
    authorizationEndpoint: p.authorizationEndpoint,
  }),
  ...(p.tokenEndpoint !== undefined && { tokenEndpoint: p.tokenEndpoint }),
  ...(p.userInfoEndpoint !== undefined && { userInfoEndpoint: p.userInfoEndpoint }),
  ...(p.jwksEndpoint !== undefined && { jwksEndpoint: p.jwksEndpoint }),
  ...(p.scopes !== undefined && { scopes: p.scopes }),
  ...(p.usePKCE !== undefined && { usePKCE: p.usePKCE }),
  ...(p.requireEmailVerified !== undefined && { requireEmailVerified: p.requireEmailVerified }),
  ...(organizationId !== undefined && { organizationId }),
});

/** A sign-in document's selector (`email`, `domain` or `providerId`), as the SSO service's. */
const ssoSelector = (p: S.SsoSignInPayload): SsoSignInSelector => ({
  ...(p.email !== undefined && { email: p.email }),
  ...(p.domain !== undefined && { domain: p.domain }),
  ...(p.providerId !== undefined && { providerId: p.providerId }),
});

/**
 * An admin call's failures as the client sees them: a refusal (`isAdmin`
 * fails, or the target is protected) is `403`, an unknown user `400`, a store
 * failure `500`.
 */
const asAdmin = <A, R>(
  self: Effect.Effect<A, AdminError | UserNotFoundError | AuthError, R>,
): Effect.Effect<A, S.Forbidden | S.BadRequest | S.InternalServerError, R> =>
  Effect.catchTags(self, adminFailures);

/** The `catchTags` cases of {@link asAdmin}. */
const adminFailures = {
  AdminError: (e: AdminError) =>
    Effect.fail(
      new S.Forbidden({ message: e.message, ...(e.code !== undefined && { code: e.code }) }),
    ),
  UserNotFoundError: accountTokenRefusals.UserNotFoundError,
  AuthError: accountTokenRefusals.AuthError,
};

/**
 * The signed-in actor and the admin service: `401` without a session, `404`
 * when admin is not enabled.
 */
const adminActor = (request: HttpServerRequest.HttpServerRequest, cfg: ResolvedCookieConfig) =>
  Effect.gen(function* () {
    const resolved = yield* requireSession(request, cfg);
    const admin = yield* resolveAdmin;
    return { admin: admin.service, actor: resolved.user, session: resolved.session };
  });

/**
 * The signed-in caller, when they are an administrator (what the OAuth-client,
 * SSO-provider and domain attestation and release endpoints gate on): `401`
 * without a session, `403` otherwise. The rule is the mounted
 * `AdminService`'s `requireAdmin`, so its `AdminConfig` (`adminRoles`,
 * `adminUserIds`, `requireSecondFactor`)
 * governs these endpoints as it does `/admin/users`; without an
 * `AdminService`, the default `isAdmin` rule (role `admin`).
 */
const requireAdminCaller = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Effect.gen(function* () {
    const resolved = yield* requireSession(request, cfg);
    const admin = yield* Effect.serviceOption(AdminService);
    if (Option.isSome(admin)) {
      yield* asAdmin(admin.value.requireAdmin(resolved.user));
    } else if (!isAdmin(resolved.user)) {
      return yield* new S.Forbidden({ message: "Admin privileges required" });
    }
    return resolved.user;
  });

/**
 * A bodiless admin call on the user the URL's `:id` names (a removal, a
 * revocation, a lifted ban), as the signed-in actor: `204` once it is done.
 */
const adminAction =
  (
    cfg: ResolvedCookieConfig,
    act: (
      admin: typeof AdminService.Service,
      actor: Types.User,
      userId: string,
    ) => Effect.Effect<unknown, AdminError | UserNotFoundError | AuthError>,
  ) =>
  ({
    params,
    request,
  }: {
    readonly params: { readonly id: string };
    readonly request: HttpServerRequest.HttpServerRequest;
  }) =>
    Effect.gen(function* () {
      const { admin, actor } = yield* adminActor(request, cfg);
      yield* asAdmin(act(admin, actor, params.id));
    }).pipe(JsonApiErrors.mapHttpErrors);

/**
 * Layer implementing the `admin-users` group: user administration (see
 * `adminUsersGroup` in `HttpApi.ts`).
 */
export const adminUsersGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "admin-users", (handlers) =>
    handlers
      .handle("list", ({ query, request }) =>
        Effect.gen(function* () {
          const { admin, actor } = yield* adminActor(request, cfg);
          const result = yield* asAdmin(admin.listUsers(actor, listUsersQuery(query)));
          const users = yield* Effect.forEach(result.users, loadAdminUserResource, {
            concurrency: 1,
          });
          return Handlers.collection(users, { meta: { total: result.total } });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { admin, actor } = yield* adminActor(request, cfg);
          const user = yield* asAdmin(
            admin.setRole(actor, params.id, payload.data.attributes.role),
          );
          return Handlers.data(yield* loadAdminUserResource(user));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { admin, actor } = yield* adminActor(request, cfg);
          yield* Effect.catchTags(admin.removeUser(actor, params.id), {
            AdminError: adminFailures.AdminError,
            AuthError: adminFailures.AuthError,
            LastOrganizationOwnerError: lastOwnerConflict,
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle(
        "deleteSessions",
        adminAction(cfg, (admin, actor, id) => admin.revokeUserSessions(actor, id)),
      ),
  );
};

/** The `user-bans` resource of a banned user: the ban fields of its `attributes`. */
const userBanResource = (user: Types.User): R.UserBan => {
  const reason = user.attributes["banReason"];
  const expiresAt = user.attributes["banExpires"];
  return R.UserBan.make({
    id: user.id,
    attributes: {
      reason: P.isString(reason) ? reason : "",
      ...(P.isNumber(expiresAt) && { expiresAt }),
    },
    relationships: { user: { data: R.User.ref(user.id) } },
  });
};

/**
 * Layer implementing the `user-bans` group: ban and unban users (see
 * `userBansGroup` in `HttpApi.ts`).
 */
export const userBansGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "user-bans", (handlers) =>
    handlers
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { admin, actor } = yield* adminActor(request, cfg);
          const banned = yield* asAdmin(
            admin.banUser(
              actor,
              payload.data.relationships.user.data.id,
              banOptions(definedKeys(payload.data.attributes ?? {})),
            ),
          );
          return Handlers.data(userBanResource(banned), {
            included: [yield* loadAdminUserResource(banned)],
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle(
        "delete",
        adminAction(cfg, (admin, actor, id) => admin.unbanUser(actor, id)),
      ),
  );
};

/**
 * Layer implementing the `impersonations` group: start and end an
 * administrator's impersonation of a user (see `impersonationsGroup` in
 * `HttpApi.ts`).
 */
export const impersonationsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "impersonations", (handlers) =>
    handlers
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { admin, actor, session: actorSession } = yield* adminActor(request, cfg);
          const issued = yield* Effect.catchTags(
            admin.impersonateUser(actor, payload.data.relationships.user.data.id, actorSession),
            { ...hookFailures, ...adminFailures },
          );
          const { session } = issued;
          const userService = yield* UserService;
          const user = yield* userService
            .getUser(session.userId)
            .pipe(Effect.catch(internalServerError));
          // The session cookie becomes the impersonation's session.
          yield* issueSession(issued, cfg, undefined, undefined);
          return Handlers.data(
            R.Impersonation.make({
              id: session.id,
              attributes: { expiresAt: session.expiresAt, createdAt: session.createdAt },
              relationships: {
                user: { data: R.User.ref(session.userId) },
                impersonator: { data: R.User.ref(actor.id) },
              },
            }),
            { included: [yield* loadUserResource(user)] },
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const admin = yield* resolveAdmin; // 404 when admin is not enabled
          if (params.id !== CURRENT) {
            return yield* new S.NotFound({ message: "Impersonation not found" });
          }
          const { resolved, token } = yield* resolveSession(request, cfg);
          if (!Types.isImpersonationSession(resolved.session)) {
            return yield* new S.NotFound({ message: "This session is not an impersonation" });
          }
          yield* admin.service.stopImpersonating(resolved.session, token).pipe(
            // A hook or store failure is a `500`, as signing out answers it.
            Effect.catch((e): Effect.Effect<never, S.NotFound | S.InternalServerError> =>
              P.isTagged(e, "AdminError")
                ? Effect.fail(new S.NotFound({ message: "This session is not an impersonation" }))
                : internalServerError(e),
            ),
          );
          return yield* clearSessionCookies(request, cfg, token);
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/**
 * An API-key call's failures: a refusal (or a key the caller does not own) is
 * `400`, a change from an impersonation session or a creation on an account
 * with no verified identifier `403`.
 */
const asApiKeyOwner = <A, R>(
  self: Effect.Effect<
    A,
    | ApiKeyError
    | AuthError
    | ImpersonationForbiddenError
    | Errors.ReauthenticationRequiredError
    | UnverifiedAccountError,
    R
  >,
): Effect.Effect<A, S.BadRequest | S.Forbidden | S.InternalServerError, R> =>
  Effect.catchTags(self, {
    ApiKeyError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
    AuthError: (e) => internalServerError(e),
    ImpersonationForbiddenError: forbiddenFor,
    ReauthenticationRequiredError: forbiddenFor,
    UnverifiedAccountError: forbiddenFor,
  });

/**
 * The one message every API key that does not resolve is answered with:
 * unknown, disabled, expired, exhausted, missing or ownerless alike,
 * so the answer never tells them apart. The reason goes to the server log.
 */
const API_KEY_REFUSED = "Invalid API key";

/**
 * Refuse a key resolution with the identical `401`, logging only why (never
 * the key, which no log line or error ever carries).
 */
const refuseApiKey = (reason: string): Effect.Effect<never, S.Unauthorized> =>
  Effect.logInfo("[effect-auth] API key refused").pipe(
    Effect.annotateLogs({ reason }),
    Effect.andThen(Effect.fail(new S.Unauthorized({ message: API_KEY_REFUSED }))),
  );

/** Set `name: value` on whatever response the handler ends up sending, error or not. */
const setResponseHeader = (
  name: string,
  value: string,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  HttpEffect.appendPreResponseHandler((_request, response) =>
    Effect.succeed(HttpServerResponse.setHeader(response, name, value)),
  );

/**
 * The `429` of a real key over its own `rateLimit`, with `Retry-After` in
 * whole seconds (rounded up) when the limiter said how long.
 */
const apiKeyRateLimited = (
  retryAfter?: Duration.Duration,
): Effect.Effect<never, S.TooManyRequests, HttpServerRequest.HttpServerRequest> =>
  Effect.gen(function* () {
    if (retryAfter !== undefined) {
      yield* setResponseHeader("retry-after", String(Math.ceil(Duration.toSeconds(retryAfter))));
    }
    return yield* new S.TooManyRequests({ message: "Too many requests" });
  });

/**
 * `GET /api-keys/current`: the key the request carries in an API-key
 * header, verified with `verifyWithRateLimit` (no required permissions, so
 * the app checks those through the policy kernel), and the user it acts as.
 * The session cookie and bearer token are never read here, so a key always
 * wins over them. `404` before anything is read when API keys are off.
 */
const resolveCurrentApiKey = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Effect.gen(function* () {
    yield* setResponseHeader("cache-control", "no-store");
    const apiKey = yield* resolveApiKey; // 404 when API keys are not enabled
    const presented = extractApiKey(fromHeaders(request.headers), {
      ...(cfg.apiKeyHeaders !== undefined && { apiKeyHeaders: cfg.apiKeyHeaders }),
    });
    if (Option.isNone(presented)) return yield* refuseApiKey("no API key header");
    const result = yield* storeFailure(apiKey.service.verifyWithRateLimit(presented.value));
    if (result.reason === "rate-limited") return yield* apiKeyRateLimited(result.retryAfter);
    if (!result.valid || result.apiKey === undefined) {
      return yield* refuseApiKey(result.error ?? "API key refused");
    }
    const key = result.apiKey;
    const userService = yield* UserService;
    const user = yield* userService.getUser(key.userId).pipe(
      Effect.catchTags({
        // Owner existence, ban and SCIM deactivation are decided in `verify`, before
        // the limit and the spend; this covers a delete racing the read.
        UserNotFoundError: () => refuseApiKey("API key owner not found"),
        AuthError: (e) => internalServerError(e),
      }),
    );
    return Handlers.data(apiKeyResource(key), { included: [yield* loadUserResource(user)] });
  });

/**
 * Layer implementing the `api-keys` group: the signed-in user's API keys, and
 * `GET /api-keys/current`, the resolution of a presented key (see
 * `apiKeysGroup` in `HttpApi.ts`).
 */
export const apiKeysGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const cfg = resolveCookieConfig(config, multiSession);

  /** The caller's id and the API-key service: `401` without a session, `404` when off. */
  const owner = (request: HttpServerRequest.HttpServerRequest) =>
    Effect.gen(function* () {
      const resolved = yield* requireSession(request, cfg);
      const apiKey = yield* resolveApiKey;
      return { apiKey: apiKey.service, userId: resolved.user.id, session: resolved.session };
    });

  return HttpApiBuilder.group(AuthApi, "api-keys", (handlers) =>
    handlers
      .handle("current", ({ request }) =>
        resolveCurrentApiKey(request, cfg).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const { apiKey, userId } = yield* owner(request);
          const keys = yield* storeFailure(apiKey.list(userId));
          return Handlers.collection(keys.map(apiKeyResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { resolved } = yield* resolveAnySession(request, cfg);
          // A machine-issued session mints a key only when its device grant
          // carries the API-key scope the user approved; a browser session
          // only within minutes of its sign-in, so a stolen or long-lived
          // session cannot turn itself into a key that never expires.
          if (!mayCreateApiKey(resolved.session)) {
            yield* requireInteractiveCredential(resolved.session);
            yield* requireRecentSignIn(resolved.session, "Sign in again to create an API key");
          }
          yield* refuseWhileImpersonating(resolved.session);
          yield* refuseOperatorAttributes(payload.data.attributes);
          const apiKey = yield* resolveApiKey;
          // The answer carries the raw key, shown this once.
          yield* noStore;
          const result = yield* asApiKeyOwner(
            apiKey.service
              .create(resolved.user.id, apiKeyCreateOptions(payload.data.attributes))
              .pipe(actingAs(resolved.session)),
          );
          // The plaintext key is shown this once, in `meta`.
          return Handlers.data(apiKeyResource(result.apiKey), { meta: { key: result.key } });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          // Widening a key's permissions, expiry or uses is minting more of
          // it, so it takes an interactive session (`owner` refuses any
          // other), whatever the grant's scopes.
          const { apiKey, userId, session } = yield* owner(request);
          yield* refuseWhileImpersonating(session);
          yield* refuseOperatorAttributes(payload.data.attributes ?? {});
          const updated = yield* asApiKeyOwner(
            apiKey
              .update(userId, params.id, apiKeyUpdate(payload.data.attributes ?? {}))
              .pipe(actingAs(session)),
          );
          return Handlers.data(apiKeyResource(updated));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { apiKey, userId, session } = yield* owner(request);
          yield* refuseWhileImpersonating(session);
          yield* asApiKeyOwner(apiKey.delete(userId, params.id).pipe(actingAs(session)));
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/** The `passkeys` resource of a stored credential: never its public key or counter. */
const passkeyResource = (credential: WebAuthnCredential): R.Passkey =>
  R.Passkey.make({
    id: credential.id,
    attributes: {
      createdAt: DateTime.toEpochMillis(credential.createdAt),
      ...definedKeys({
        name: credential.name,
        transports: credential.transports,
        backupEligible: credential.backupEligible,
        backupState: credential.backupState,
        aaguid: credential.aaguid,
        attestation: credential.attestation,
      }),
    },
    relationships: { user: { data: R.User.ref(credential.userId) } },
  });

/** A registration challenge as the options for `navigator.credentials.create()`. */
const passkeyRegistrationResource = (
  registration: RegistrationChallenge,
): R.PasskeyRegistration => {
  const challenge = Base64Url.encode(registration.challenge);
  return R.PasskeyRegistration.make({
    id: challenge,
    attributes: {
      publicKey: {
        challenge,
        rp: registration.rp,
        user: registration.user,
        pubKeyCredParams: registration.pubKeyCredParams,
        excludeCredentials: registration.excludeCredentials,
        authenticatorSelection: registration.authenticatorSelection,
        attestation: registration.attestation,
        timeout: registration.timeout,
        ...definedKeys({ extensions: registration.extensions }),
      },
      expiresAt: DateTime.makeUnsafe(registration.expiresAt),
    },
  });
};

/** An authentication challenge as the options for `navigator.credentials.get()`. */
const passkeySignInResource = (signIn: AuthenticationChallenge): R.PasskeySignIn => {
  const challenge = Base64Url.encode(signIn.challenge);
  return R.PasskeySignIn.make({
    id: challenge,
    attributes: {
      publicKey: {
        challenge,
        rpId: signIn.rpId,
        userVerification: signIn.userVerification,
        timeout: signIn.timeout,
        allowCredentials: signIn.allowCredentials,
      },
      expiresAt: DateTime.makeUnsafe(signIn.expiresAt),
    },
  });
};

/**
 * The name and display name the authenticator files a new passkey under:
 * the account's email address, else its username or phone number, else its
 * name or id.
 */
const passkeyUserOf = (user: Types.User) =>
  Effect.map(userIdentifiers(user), (identifiers) => {
    const name = Option.match(Arr.head(Arr.sort(identifiers, identifierPreference)), {
      onNone: () => user.name ?? user.id,
      onSome: (identifier) => identifier.value,
    });
    return { id: user.id, name, displayName: user.name ?? name };
  });

const IDENTIFIER_PREFERENCE: ReadonlyArray<Identifier["type"]> = ["email", "username", "phone"];

/** Email before username before phone, verified before not. */
const identifierPreference = Order.mapInput(
  Order.Tuple([Order.Number, Order.Boolean]),
  (identifier: Identifier) =>
    [IDENTIFIER_PREFERENCE.indexOf(identifier.type), !identifier.verified] as const,
);

/** The WebAuthn failures of a credential change, as HTTP errors. */
type PasskeyOwnerError =
  | Errors.WebAuthnVerificationError
  | Errors.ChallengeNotFoundError
  | Errors.ChallengeExpiredError
  | Errors.CredentialNotFoundError
  | Errors.PasskeyLimitError
  | AuthError
  | ImpersonationForbiddenError
  | Errors.ReauthenticationRequiredError
  | UnverifiedAccountError;

const asPasskeyOwner = <A, R>(
  self: Effect.Effect<A, PasskeyOwnerError, R>,
): Effect.Effect<
  A,
  S.BadRequest | S.Forbidden | S.NotFound | S.Conflict | S.InternalServerError,
  R
> =>
  Effect.catchTags(self, {
    WebAuthnVerificationError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
    PasskeyLimitError: (e) => Effect.fail(new S.Conflict({ message: e.message, code: e.code })),
    ChallengeNotFoundError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
    ChallengeExpiredError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
    CredentialNotFoundError: () => Effect.fail(new S.NotFound({ message: "Passkey not found" })),
    AuthError: (e) => internalServerError(e),
    ImpersonationForbiddenError: forbiddenFor,
    ReauthenticationRequiredError: forbiddenFor,
    UnverifiedAccountError: forbiddenFor,
  });

/**
 * The signed-in caller and the WebAuthn service: `401` without a session,
 * `404` when passkeys are off.
 */
const passkeyOwner = (request: HttpServerRequest.HttpServerRequest, cfg: ResolvedCookieConfig) =>
  Effect.gen(function* () {
    const resolved = yield* requireSession(request, cfg);
    const webAuthn = yield* resolveWebAuthn;
    return { webAuthn: webAuthn.service, ...resolved };
  });

/**
 * The caller's own passkey by id: another user's answers `404`, as an unknown
 * id does.
 */
const ownPasskey = (
  webAuthn: typeof WebAuthnService.Service,
  userId: string,
  credentialId: string,
) =>
  Effect.flatMap(storeFailure(webAuthn.listCredentials(userId)), (credentials) =>
    Option.match(
      Arr.findFirst(credentials, (credential) => credential.id === credentialId),
      {
        onNone: () => Effect.fail(new S.NotFound({ message: "Passkey not found" })),
        onSome: Effect.succeed,
      },
    ),
  );

/**
 * Layer implementing the `passkey-registrations` group (see
 * `passkeyRegistrationsGroup` in `HttpApi.ts`).
 */
export const passkeyRegistrationsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "passkey-registrations", (handlers) =>
    handlers.handle("create", ({ request }) =>
      Effect.gen(function* () {
        const { webAuthn, user, session } = yield* passkeyOwner(request, cfg);
        yield* refuseWhileImpersonating(session);
        const registration = yield* asPasskeyOwner(
          Effect.flatMap(passkeyUserOf(user), (passkeyUser) =>
            webAuthn.generateRegistrationChallenge(passkeyUser),
          ).pipe(actingAs(session)),
        );
        return Handlers.data(passkeyRegistrationResource(registration));
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
  );
};

/** Layer implementing the `passkeys` group (see `passkeysGroup` in `HttpApi.ts`). */
export const passkeysGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const cfg = resolveCookieConfig(config, multiSession);
  return HttpApiBuilder.group(AuthApi, "passkeys", (handlers) =>
    handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const { webAuthn, user } = yield* passkeyOwner(request, cfg);
          const credentials = yield* storeFailure(webAuthn.listCredentials(user.id));
          return Handlers.collection(credentials.map(passkeyResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { webAuthn, user, session } = yield* passkeyOwner(request, cfg);
          yield* refuseWhileImpersonating(session);
          const { name, credential } = payload.data.attributes;
          const registered = yield* asPasskeyOwner(
            webAuthn
              .verifyRegistration(
                user.id,
                base64UrlDecode(payload.data.relationships.registration.data.id),
                {
                  credentialId: base64UrlDecode(credential.id),
                  attestationObject: base64UrlDecode(credential.attestationObject),
                  clientDataJSON: base64UrlDecode(credential.clientDataJSON),
                },
              )
              .pipe(actingAs(session)),
          );
          const stored =
            name === undefined
              ? registered.credential
              : yield* asPasskeyOwner(
                  webAuthn.renameCredential(user.id, registered.credential.id, name),
                );
          return Handlers.data(passkeyResource(stored));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { webAuthn, user } = yield* passkeyOwner(request, cfg);
          const credential = yield* ownPasskey(webAuthn, user.id, params.id);
          const name = payload.data.attributes?.name;
          if (name === undefined) return Handlers.data(passkeyResource(credential));
          const renamed = yield* asPasskeyOwner(
            webAuthn.renameCredential(user.id, credential.id, name),
          );
          return Handlers.data(passkeyResource(renamed));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { webAuthn, user, session } = yield* passkeyOwner(request, cfg);
          yield* refuseWhileImpersonating(session);
          const credential = yield* ownPasskey(webAuthn, user.id, params.id);
          yield* asPasskeyOwner(
            webAuthn.deleteCredential(user.id, credential.id).pipe(actingAs(session)),
          );
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/**
 * Layer implementing the `passkey-sign-ins` group (see `passkeySignInsGroup`
 * in `HttpApi.ts`).
 */
export const passkeySignInsGroupLayer = HttpApiBuilder.group(
  AuthApi,
  "passkey-sign-ins",
  (handlers) =>
    handlers.handle("create", () =>
      Effect.gen(function* () {
        const passkeys = yield* resolvePasskeySignIn;
        // The challenge is this caller's alone: a cached answer would hand it
        // to the next caller.
        yield* noStore;
        const signIn = yield* storeFailure(passkeys.service.begin());
        return Handlers.data(passkeySignInResource(signIn));
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
);

/**
 * Layer implementing the `oauth-clients` group: the OIDC provider's client
 * registry, for administrators (see `oauthClientsGroup` in `HttpApi.ts`).
 */
export const oauthClientsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);

  /** The administrator's id and the provider: `401`, `403`, or `404` when it is off. */
  const administrator = (request: HttpServerRequest.HttpServerRequest) =>
    Effect.gen(function* () {
      const user = yield* requireAdminCaller(request, cfg);
      const oidc = yield* resolveOidcProvider;
      return { oidc: oidc.service, userId: user.id };
    });

  return HttpApiBuilder.group(AuthApi, "oauth-clients", (handlers) =>
    handlers
      .handle("list", ({ request }) =>
        Effect.gen(function* () {
          const { oidc } = yield* administrator(request);
          const clients = yield* storeFailure(oidc.listClients);
          return Handlers.collection(clients.map(oauthClientResource));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const { oidc, userId } = yield* administrator(request);
          // The answer may carry the client secret, shown this once.
          yield* noStore;
          const result = yield* oidcProviderFailures(
            oidc.registerClient(oauthClientInput(definedKeys(payload.data.attributes)), userId),
          );
          // A confidential client's secret is shown this once, in `meta`.
          return Handlers.data(oauthClientResource(result.client), {
            meta: result.clientSecret === undefined ? {} : { clientSecret: result.clientSecret },
          });
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const { oidc } = yield* administrator(request);
          const updated = yield* oidcProviderFailures(
            oidc.updateClient(params.id, oauthClientUpdate(payload.data.attributes ?? {})),
          );
          return Handlers.data(oauthClientResource(updated));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          const { oidc } = yield* administrator(request);
          yield* oidcProviderFailures(oidc.deleteClient(params.id));
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/** An SSO call's failures: a refusal is `400`, a store failure `500`. */
const asSsoRequest = <A, R>(
  self: Effect.Effect<A, SsoError | AuthError, R>,
): Effect.Effect<A, S.BadRequest | S.InternalServerError, R> =>
  Effect.catchTags(self, {
    SsoError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
    AuthError: (e) => internalServerError(e),
  });

/**
 * Layer implementing the `sso-providers` group: register, rotate or remove an
 * enterprise SSO connection (see `ssoProvidersGroup` in `HttpApi.ts`).
 */
export const ssoProvidersGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "sso-providers", (handlers) =>
    handlers
      .handle("create", ({ payload, request }) =>
        Effect.gen(function* () {
          const user = yield* requireAdminCaller(request, cfg);
          const sso = yield* resolveSso;
          // The attributes are a union discriminated on `protocol`; without one
          // they are an OIDC registration.
          const attributes = payload.data.attributes;
          const organizationId = payload.data.relationships?.organization?.data?.id;
          const provider =
            attributes.protocol === "saml"
              ? yield* asSsoRequest(
                  sso.service.registerSamlProvider(
                    user.id,
                    samlRegistration(attributes, organizationId),
                  ),
                )
              : yield* asSsoRequest(
                  sso.service.registerProvider(
                    user.id,
                    oidcRegistration(attributes, organizationId),
                  ),
                );
          return Handlers.data(ssoProviderResource(provider, yield* Clock.currentTimeMillis));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("update", ({ params, payload, request }) =>
        Effect.gen(function* () {
          yield* requireAdminCaller(request, cfg);
          const sso = yield* resolveSso;
          const { clientSecret, idpCertificates } = payload.data.attributes;
          const provider = yield* asSsoRequest(
            sso.service.updateProvider(params.id, {
              ...(clientSecret !== undefined && { clientSecret }),
              ...(idpCertificates !== undefined && { idpCertificates }),
            }),
          );
          return Handlers.data(ssoProviderResource(provider, yield* Clock.currentTimeMillis));
        }).pipe(JsonApiErrors.mapHttpErrors),
      )
      .handle("delete", ({ params, request }) =>
        Effect.gen(function* () {
          yield* requireAdminCaller(request, cfg);
          const sso = yield* resolveSso;
          yield* asSsoRequest(sso.service.deleteProvider(params.id));
        }).pipe(JsonApiErrors.mapHttpErrors),
      ),
  );
};

/**
 * Layer implementing the `sso-authorizations` group: start an SSO sign-in
 * (see `ssoAuthorizationsGroup` in `HttpApi.ts`).
 *
 * The answer sets the pre-login cookie (`<name>_sso_state`, `HttpOnly`,
 * `SameSite=None; Secure`, ten minutes) holding the round-trip state, which
 * `POST /sso/callback` and the SAML ACS require: a sign-in finishes only in
 * the browser that started it. Pass the same `config` as `authGroupLayer`'s,
 * so both name the same cookie.
 */
export const ssoAuthorizationsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "sso-authorizations", (handlers) =>
    handlers.handle("create", ({ payload }) =>
      Effect.gen(function* () {
        const sso = yield* resolveSso;
        // The single-use callback state is this caller's alone: a cached
        // answer would hand it to the next caller.
        yield* noStore;
        const result = yield* asSsoRequest(
          sso.service.signIn(ssoSelector(payload.data.attributes)),
        );
        yield* setResponseCookie(
          ssoStateCookieName(cfg),
          result.state,
          ssoStateCookieOptions(cfg, SSO_STATE_COOKIE_MAX_AGE_SECONDS),
        );
        return Handlers.data(
          R.SsoAuthorization.make({ id: result.state, attributes: { url: result.url } }),
        );
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
  );
};

/**
 * Layer implementing the `tokens` group: sign a JWT for the signed-in user
 * (see `tokensGroup` in `HttpApi.ts`).
 */
export const tokensGroupLayer = (config?: CookieConfig, multiSession?: MultiSessionConfig) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "tokens", (handlers) =>
    handlers.handle("create", ({ request }) =>
      Effect.gen(function* () {
        const resolved = yield* requireSession(request, cfg);
        // A JWT cannot be revoked, so it would outlive the impersonation.
        yield* refuseWhileImpersonating(resolved.session);
        const jwt = yield* resolveJwt;
        yield* noStore;
        const { token, expiresAt } = yield* storeFailure(
          jwt.service
            .sign(resolved.user)
            .pipe(
              actingAs(resolved.session),
              Effect.catchTag("ImpersonationForbiddenError", forbiddenFor),
            ),
        );
        // A token is not stored: its id is its digest, never the token itself.
        return Handlers.data(
          R.Token.make({
            id: yield* digestToken(token),
            attributes: { token, expiresAt: DateTime.toEpochMillis(expiresAt) },
          }),
        );
      }).pipe(JsonApiErrors.mapHttpErrors),
    ),
  );
};

/** A device authorization request as its `device-authorizations` resource. */
const deviceAuthorizationResource = (request: DeviceAuthorizationRequest): R.DeviceAuthorization =>
  R.DeviceAuthorization.make({
    id: request.id,
    attributes: {
      clientId: request.clientId,
      clientName: request.clientName,
      scopes: [...request.scopes],
      status: request.status,
      expiresAt: DateTime.toEpochMillis(request.expiresAt),
    },
  });

/**
 * Run a lookup or decision on a device's user code for the signed-in caller:
 * the caller's per-user limit first, then the step, answering the request as
 * its resource; an unknown, expired or decided code is `400`, a store failure
 * `500`.
 */
const deviceStep = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  step: (
    device: typeof DeviceAuthorizationService.Service,
    caller: Types.Session,
  ) => Effect.Effect<
    DeviceAuthorizationRequest,
    DeviceCodeError | ImpersonationForbiddenError | InteractiveSessionRequiredError | AuthError
  >,
) =>
  Effect.gen(function* () {
    // The verification page is signed in: approving grants the device a
    // session for the caller, and denying or looking up a code without one
    // would let anyone grief or probe pending requests.
    // A machine session is refused before anything is read: approving from
    // one would let a device grant widen itself.
    const caller = (yield* requireSession(request, cfg)).session;
    const device = yield* resolveDevice;
    yield* applyUserCodeRateLimit(caller.userId, device.service);
    const answered = yield* step(device.service, caller).pipe(
      Effect.catchTags({
        DeviceCodeError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
        ImpersonationForbiddenError: forbiddenFor,
        InteractiveSessionRequiredError: forbiddenFor,
        AuthError: (e) => internalServerError(e),
      }),
    );
    return Handlers.data(deviceAuthorizationResource(answered));
  }).pipe(JsonApiErrors.mapHttpErrors);

/**
 * Layer implementing the `device-authorizations` group: the verification
 * page's lookup, approval or denial of a device's user code (see
 * `deviceAuthorizationsGroup` in `HttpApi.ts`).
 */
export const deviceAuthorizationsGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);

  return HttpApiBuilder.group(AuthApi, "device-authorizations", (handlers) =>
    handlers
      .handle("lookup", ({ payload, request }) =>
        deviceStep(request, cfg, (device) => device.lookup(payload.data.attributes.userCode)),
      )
      .handle("decide", ({ payload, request }) => {
        const { userCode, decision } = payload.data.attributes;
        return deviceStep(request, cfg, (device, caller) =>
          decision === "approved"
            ? device.approve(userCode, caller)
            : device.deny(userCode, caller.userId),
        );
      }),
  );
};

/**
 * Every group of the {@link AuthApi} contract, with the JSON:API protocol
 * middleware its resource groups declare: what `HttpApiBuilder.layer(AuthApi)`
 * needs to build. `make` and `makeAsync` use it; compose it yourself to serve
 * the contract from your own `HttpApiBuilder` (the SCIM group is always
 * mounted and answers `404` until `ScimService` is provided).
 * `signUpAttributes` is {@link AuthWebHandlerOptions.signUpAttributes}: the
 * attribute keys `POST /users` accepts (default none). `ssoRedirect` is
 * {@link AuthWebHandlerOptions.sso}: where the SAML ACS sends the browser.
 *
 * @since 0.1.0
 * @category layers
 */
export const groupLayers = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
  signUpAttributes?: ReadonlyArray<string>,
  ssoRedirect?: SsoRedirectConfig,
) =>
  Layer.mergeAll(
    authGroupLayer(config, multiSession, ssoRedirect),
    sessionsGroupLayer(config, multiSession),
    identifiersGroupLayer(config, multiSession),
    usersGroupLayer(config, multiSession, signUpAttributes),
    secondFactorChallengesGroupLayer(config, multiSession),
    otpChallengesGroupLayer(config, multiSession),
    emailVerificationsGroupLayer(config, multiSession),
    passwordResetsGroupLayer,
    googleOneTapNoncesGroupLayer,
    emailChangesGroupLayer(config, multiSession),
    reauthenticationsGroupLayer(config, multiSession),
    accountDeletionsGroupLayer(config, multiSession),
    multiFactorEnrollmentsGroupLayer(config, multiSession),
    backupCodeSetsGroupLayer(config, multiSession),
    deviceSessionsGroupLayer(config, multiSession),
    organizationsGroupLayer(config, multiSession),
    organizationMembersGroupLayer(config, multiSession),
    invitationsGroupLayer(config, multiSession),
    organizationDomainsGroupLayer(config, multiSession),
    organizationRolesGroupLayer(config, multiSession),
    teamsGroupLayer(config, multiSession),
    teamMembersGroupLayer(config, multiSession),
    adminUsersGroupLayer(config, multiSession),
    userBansGroupLayer(config, multiSession),
    impersonationsGroupLayer(config, multiSession),
    apiKeysGroupLayer(config, multiSession),
    passkeyRegistrationsGroupLayer(config, multiSession),
    passkeysGroupLayer(config, multiSession),
    passkeySignInsGroupLayer,
    oauthClientsGroupLayer(config, multiSession),
    ssoProvidersGroupLayer(config, multiSession),
    ssoAuthorizationsGroupLayer(config, multiSession),
    tokensGroupLayer(config, multiSession),
    deviceAuthorizationsGroupLayer(config, multiSession),
    scimGroupLayer,
  ).pipe(
    // The protocol middleware the JSON:API endpoints declare: content
    // negotiation, schema errors as error documents, and the create's
    // `Location` header.
    Layer.provideMerge(JsonApiMiddleware.layer),
  );

/** RFC 8628 §3.4's `grant_type`. */
const DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

/** An RFC 6749 §5.2 error response, status 400. */
const oauthError = (error: string, description?: string): Effect.Effect<never, S.OAuthError> =>
  Effect.fail(
    new S.OAuthError({
      error,
      ...(description !== undefined && { error_description: description }),
    }),
  );

/** RFC 6749 §3.3's space-delimited `scope`, as a list. */
const scopeList = (scope?: string): ReadonlyArray<string> =>
  scope === undefined ? [] : Arr.filter(Str.split(scope, " "), Str.isNonEmpty);

/**
 * Where the SAML assertion consumer service sends the browser once it has
 * judged the IdP's response. The ACS is a top-level form POST, so it answers
 * with a `303` redirect, never a body.
 */
export interface SsoRedirectConfig {
  /** Where a signed-in browser goes: an absolute URL or a root-relative path. Default `"/"`. */
  readonly redirectTo?: string;
  /**
   * Where a refused response sends the browser, with an `error` query
   * parameter: `access_denied` (the response was refused),
   * `temporarily_unavailable` (rate limited) or `server_error`. Default
   * {@link redirectTo}.
   */
  readonly errorRedirectTo?: string;
  /**
   * Where a sign-in that needs a second factor sends the browser, with no
   * session cookie. The challenge rides in the URL fragment, which the browser
   * never sends to a server or in a `Referer`: `#second_factor=<token>&expires_at=<ms>`.
   * Redeem the token with a code at `POST /second-factor-challenges/verifications`
   * (the client's second-factor continuation). Default {@link redirectTo}.
   */
  readonly secondFactorRedirectTo?: string;
}

/** `target` with a second-factor challenge in its fragment, replacing any fragment it had. */
const withSecondFactorFragment = (target: string, challenge: SecondFactorChallenge): string =>
  `${target.split("#")[0]}#${new URLSearchParams({
    second_factor: challenge.token,
    expires_at: String(DateTime.toEpochMillis(challenge.expiresAt)),
  }).toString()}`;

/** `target` with `error` set in its query; a root-relative target stays root-relative. */
const withErrorParam = (target: string, error: string): string => {
  if (URL.canParse(target)) {
    const url = new URL(target);
    url.searchParams.set("error", error);
    return url.toString();
  }
  const url = new URL(target, "http://relative.invalid");
  url.searchParams.set("error", error);
  return `${url.pathname}${url.search}${url.hash}`;
};

/** Layer implementing the `auth` group handlers. */
export const authGroupLayer = (
  config?: CookieConfig,
  multiSession?: MultiSessionConfig,
  ssoRedirect?: SsoRedirectConfig,
) => {
  const cfg = resolveCookieConfig(config, multiSession);
  const ssoRedirectTo = ssoRedirect?.redirectTo ?? "/";
  const ssoErrorRedirectTo = ssoRedirect?.errorRedirectTo ?? ssoRedirectTo;
  const ssoSecondFactorRedirectTo = ssoRedirect?.secondFactorRedirectTo ?? ssoRedirectTo;

  const refused = (error: string) => (cause: Cause.YieldableError) =>
    Effect.logWarning("[effect-auth] SAML response refused", cause).pipe(
      Effect.as(
        HttpServerResponse.redirect(withErrorParam(ssoErrorRedirectTo, error), {
          status: 303,
        }),
      ),
    );

  return HttpApiBuilder.group(AuthApi, "auth", (handlers) =>
    handlers
      .handle("deviceCode", ({ payload }) =>
        Effect.gen(function* () {
          const device = yield* resolveDevice;
          // RFC 8628 §3.2: the answer carries the device code, the secret
          // the device polls with.
          yield* noStore;
          if (payload.client_id === undefined || payload.client_id === "") {
            return yield* oauthError("invalid_request", "client_id is required");
          }
          const scopes = scopeList(payload.scope);
          const begun = yield* device.service
            .begin({
              clientId: payload.client_id,
              ...(Arr.isReadonlyArrayNonEmpty(scopes) && { scopes }),
            })
            .pipe(
              Effect.catchTags({
                DeviceClientError: (e) => oauthError(e.error, e.message),
                AuthError: (e) => internalServerError(e),
              }),
            );
          return {
            device_code: begun.deviceCode,
            user_code: begun.userCode,
            verification_uri: begun.verificationUri,
            verification_uri_complete: begun.verificationUriComplete,
            expires_in: begun.expiresIn,
            interval: begun.interval,
          };
        }),
      )
      .handle("deviceToken", ({ payload }) =>
        Effect.gen(function* () {
          const device = yield* resolveDevice;
          // A token response (RFC 8628 §3.5, RFC 6749 §5.1): never cached.
          yield* noStore;
          if (payload.grant_type !== DEVICE_CODE_GRANT_TYPE) {
            return yield* payload.grant_type === undefined
              ? oauthError("invalid_request", "grant_type is required")
              : oauthError(
                  "unsupported_grant_type",
                  `grant_type must be ${DEVICE_CODE_GRANT_TYPE}`,
                );
          }
          if (payload.device_code === undefined || payload.device_code === "") {
            return yield* oauthError("invalid_request", "device_code is required");
          }
          if (payload.client_id === undefined || payload.client_id === "") {
            return yield* oauthError("invalid_request", "client_id is required");
          }
          const result = yield* device.service.poll(payload.device_code, payload.client_id).pipe(
            Effect.catchTags({
              DevicePollError: (e) => oauthError(e.error, e.message),
              SessionNotFoundError: (e) => internalServerError(e),
              SessionExpiredError: (e) => internalServerError(e),
              UserNotFoundError: (e) => internalServerError(e),
              AuthError: (e) => internalServerError(e),
              // A session hook refused the grant: the device stops polling.
              // A rate limit asks it to poll more slowly instead.
              RateLimitError: (e) => oauthError("slow_down", e.message),
              ...hookRefusals((e) => oauthError("access_denied", e.message)),
            }),
          );
          const now = yield* Clock.currentTimeMillis;
          return {
            access_token: result.token,
            token_type: P.hasProperty(result.session.attributes, Types.DPOP_JKT_ATTRIBUTE)
              ? ("DPoP" as const)
              : ("Bearer" as const),
            expires_in: Math.max(
              0,
              Math.floor((DateTime.toEpochMillis(result.session.expiresAt) - now) / 1000),
            ),
            scope: Arr.join(result.grant.scopes, " "),
          };
        }),
      )
      .handle("ssoCallback", ({ payload, request }) =>
        Effect.gen(function* () {
          const sso = yield* resolveSso;
          // Login CSRF: the state must be the one this browser was handed when
          // it started the sign-in, not one an attacker started for themselves.
          if (!(yield* ssoStateMatches(readSsoStateCookie(request, cfg), payload.state))) {
            return yield* new S.BadRequest({
              message: "SSO sign-in was not started in this browser",
            });
          }
          const result = yield* sso.service.handleCallback(payload.state, payload.code).pipe(
            Effect.catchTags({
              SsoError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
              AuthError: (e) => internalServerError(e),
              ...hookFailures,
            }),
          );
          return yield* clearSsoStateCookie(yield* answerIdpSignIn(result, cfg, "sso"), cfg);
        }),
      )
      // SAML assertion consumer service. The IdP form-POSTs here through the
      // user's browser as a top-level navigation, so it answers with a
      // redirect: to `redirectTo` with the session cookie (and the
      // last-login-method hint and bearer header) set, or to
      // `errorRedirectTo` with an `error` code. The reason a response was
      // refused goes to the log, never into the URL.
      .handle("samlAcs", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const sso = yield* resolveSso;
          return yield* sso.service
            .handleSamlCallback(params.providerId, payload.SAMLResponse, payload.RelayState, {
              browserState: readSsoStateCookie(request, cfg),
            })
            .pipe(
              Effect.flatMap((result) =>
                (result.session === undefined
                  ? Effect.as(
                      noStore,
                      HttpServerResponse.redirect(
                        withSecondFactorFragment(ssoSecondFactorRedirectTo, result.secondFactor),
                        { status: 303 },
                      ),
                    )
                  : decorateSessionResponse(
                      HttpServerResponse.redirect(ssoRedirectTo, { status: 303 }),
                      result,
                      cfg,
                      "sso",
                    )
                ).pipe(Effect.flatMap((response) => clearSsoStateCookie(response, cfg))),
              ),
              Effect.catchTags({
                SsoError: refused("access_denied"),
                ...hookRefusals(refused("access_denied")),
                RateLimitError: refused("temporarily_unavailable"),
                AuthError: (e) =>
                  Effect.logError("[effect-auth] internal error", e).pipe(
                    Effect.as(
                      HttpServerResponse.redirect(
                        withErrorParam(ssoErrorRedirectTo, "server_error"),
                        {
                          status: 303,
                        },
                      ),
                    ),
                  ),
              }),
            );
        }),
      )
      .handle("deviceBoundSessionRegistration", ({ request }) =>
        registerDeviceBoundSession(request, cfg),
      )
      .handle("deviceBoundSessionRefresh", ({ request }) => refreshDeviceBoundSession(request, cfg))
      .handle("samlMetadata", ({ params }) =>
        Effect.gen(function* () {
          const sso = yield* resolveSso;
          return yield* sso.service.samlMetadata(params.providerId).pipe(
            Effect.catchTags({
              SsoError: (e) => Effect.fail(new S.BadRequest({ message: e.message })),
              AuthError: (e) => internalServerError(e),
            }),
          );
        }),
      )
      .handle("jwtJwks", () => jwksDocument())
      // --- OIDC provider ------------------------------------------------------
      .handle("oidcAuthorize", ({ query, request }) =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          // Unauthenticated: redirect to the login page carrying the original
          // authorize URL so the app can resume the flow after sign-in.
          // A store fault is a 500, never a redirect to sign in again.
          // A machine session is no sign-in here either: the user signs in.
          const session = yield* resolveSession(request, cfg).pipe(
            Effect.catchTags({
              Unauthorized: () => Effect.succeed(null),
              Forbidden: () => Effect.succeed(null),
            }),
          );
          if (session === null || query.prompt === "login") {
            // prompt=none: must not show any UI — redirect back to the client with login_required.
            if (session === null && query.prompt === "none" && query.redirect_uri !== undefined) {
              const clientId = query.client_id;
              if (clientId !== undefined) {
                const client = yield* oidc.service
                  .getClient(clientId)
                  .pipe(Effect.catchTag("AuthError", () => Effect.succeedNone));
                const redirectUri = query.redirect_uri;
                if (Option.exists(client, (c) => c.redirectUris.includes(redirectUri))) {
                  const errUrl = new URL(query.redirect_uri);
                  errUrl.searchParams.set("error", "login_required");
                  if (query.state !== undefined) errUrl.searchParams.set("state", query.state);
                  return HttpServerResponse.redirect(errUrl.toString(), { status: 302 });
                }
              }
            }
            return HttpServerResponse.redirect(oidc.service.loginRedirect(request.url), {
              status: 302,
            });
          }
          // A code would hand a client tokens and a consent that outlive the
          // impersonation.
          yield* refuseWhileImpersonating(session.resolved.session);
          // Missing client/redirect_uri cannot be answered with a redirect
          // (there is nowhere trustworthy to send the user) -> 400.
          if (query.client_id === undefined || query.redirect_uri === undefined) {
            return yield* new S.BadRequest({
              message: "client_id and redirect_uri are required",
            });
          }
          const result = yield* oidc.service
            .authorize(session.resolved.user, {
              responseType: query.response_type ?? "",
              clientId: query.client_id,
              redirectUri: query.redirect_uri,
              ...(query.scope !== undefined && { scope: query.scope }),
              ...(query.state !== undefined && { state: query.state }),
              ...(query.code_challenge !== undefined && {
                codeChallenge: query.code_challenge,
              }),
              ...(query.code_challenge_method !== undefined && {
                codeChallengeMethod: query.code_challenge_method,
              }),
              ...(query.nonce !== undefined && { nonce: query.nonce }),
              ...(query.prompt !== undefined && { prompt: query.prompt }),
              ...(query.resource !== undefined && { resource: query.resource }),
            })
            .pipe(actingAs(session.resolved.session), oidcCallerFailures);
          return HttpServerResponse.redirect(result.redirectTo, { status: 302 });
        }),
      )
      .handle("oidcConsent", ({ payload, request }) =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          // The redirect carries the authorization code.
          yield* noStore;
          const resolved = yield* requireSession(request, cfg);
          // A consent and the tokens behind it would outlive the impersonation.
          yield* refuseWhileImpersonating(resolved.session);
          const result = yield* oidc.service
            .consent(resolved.user.id, payload.consentCode, payload.accept)
            .pipe(actingAs(resolved.session), oidcCallerFailures);
          return { redirectTo: result.redirectTo };
        }),
      )
      .handle("oidcToken", ({ payload, request }) =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          // RFC 6749 §5.1: a token response is `no-store`.
          yield* noStore;
          const client = yield* oidcClientAuthentication(payload, request.headers["authorization"]);
          const dpop = yield* dpopProofHeader(request);
          const result = yield* oidc.service
            .token({
              grantType: payload.grant_type,
              ...(payload.code !== undefined && { code: payload.code }),
              ...(payload.redirect_uri !== undefined && {
                redirectUri: payload.redirect_uri,
              }),
              ...(payload.code_verifier !== undefined && {
                codeVerifier: payload.code_verifier,
              }),
              ...(payload.refresh_token !== undefined && {
                refreshToken: payload.refresh_token,
              }),
              ...(payload.scope !== undefined && { scope: payload.scope }),
              ...(payload.resource !== undefined && { resource: payload.resource }),
              ...client,
              ...dpop,
            })
            .pipe(answerTokenErrors);
          return {
            access_token: result.accessToken,
            token_type: result.tokenType,
            expires_in: result.expiresIn,
            ...(result.refreshToken !== undefined && { refresh_token: result.refreshToken }),
            ...(result.idToken !== undefined && { id_token: result.idToken }),
            scope: result.scope,
          };
        }),
      )
      .handle("oidcRevoke", ({ payload, request }) =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          yield* noStore;
          const client = yield* oidcClientAuthentication(payload, request.headers["authorization"]);
          yield* oidc.service
            .revoke({
              token: payload.token,
              ...(payload.token_type_hint !== undefined && {
                tokenTypeHint: payload.token_type_hint,
              }),
              ...client,
            })
            .pipe(answerTokenErrors);
        }),
      )
      .handle("oidcUserInfo", ({ request }) =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          yield* noStore;
          const presented = presentedAccessToken(request);
          if (Option.isNone(presented)) {
            return yield* new S.Unauthorized({ message: "Missing access token" });
          }
          const { token, presentation } = presented.value;
          return yield* oidc.service.userinfo(token, presentation).pipe(
            Effect.catchTags({
              OidcProviderError: (e) => Effect.fail(new S.Unauthorized({ message: e.message })),
              AuthError: (e) => internalServerError(e),
            }),
          );
        }),
      )
      // --- RFC 7591 dynamic client registration -------------------------------
      .handle("oidcDynamicRegister", ({ payload, request }) =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          const dcr = oidc.service.dynamicRegistration;
          if (!dcr.enabled) {
            return yield* new S.NotFound({
              message: "Dynamic client registration is not enabled",
            });
          }
          yield* applyRegistrationRateLimit(dcr.rateLimit);
          // RFC 7591 §3.2.1: the answer carries the client secret.
          yield* noStore;
          const initialAccessToken = bearerToken(request);
          const result = yield* oidc.service
            .registerDynamicClient(registrationMetadata(payload), {
              ...(Option.isSome(initialAccessToken) && {
                initialAccessToken: initialAccessToken.value,
              }),
            })
            .pipe(asRegistration);
          const registrationEndpoint = registrationEndpointOf(oidc.service);
          return {
            ...encodeOidcRegistration(result.client, registrationEndpoint),
            ...(result.clientSecret !== undefined && {
              client_secret: result.clientSecret,
              // RFC 7591 §3.2.1: 0 means the secret never expires.
              client_secret_expires_at: 0,
            }),
            registration_access_token: result.registrationAccessToken,
          };
        }),
      )
      .handle("oidcReadRegistration", ({ params, request }) =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          const token = yield* requireRegistrationAccessToken(oidc.service, request);
          const client = yield* oidc.service
            .readDynamicClient(params.clientId, token)
            .pipe(asRegistration);
          return encodeOidcRegistration(client, registrationEndpointOf(oidc.service));
        }),
      )
      .handle("oidcUpdateRegistration", ({ params, payload, request }) =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          const token = yield* requireRegistrationAccessToken(oidc.service, request);
          const client = yield* oidc.service
            .updateDynamicClient(params.clientId, token, registrationMetadata(payload))
            .pipe(asRegistration);
          return encodeOidcRegistration(client, registrationEndpointOf(oidc.service));
        }),
      )
      .handle("oidcDeleteRegistration", ({ params, request }) =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          const token = yield* requireRegistrationAccessToken(oidc.service, request);
          yield* oidc.service.deleteDynamicClient(params.clientId, token).pipe(asRegistration);
        }),
      )
      .handle("oidcDiscovery", () =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          return oidc.service.getMetadata();
        }),
      )
      .handle("oauthAuthorizationServerMetadata", () =>
        Effect.gen(function* () {
          const oidc = yield* resolveOidcProvider;
          return oidc.service.getAuthorizationServerMetadata();
        }),
      )
      .handle("oidcJwks", () =>
        // 404 when the OIDC provider is disabled.
        Effect.andThen(resolveOidcProvider, jwksDocument()),
      ),
  ).pipe(
    // The token endpoints and `/device/code` answer a request they cannot
    // decode as RFC 6749 §5.2 does.
    Layer.provide(S.OAuthTokenSchemaErrors.layer),
  );
};

// -----------------------------------------------------------------------------
// SCIM 2.0 provisioning
// -----------------------------------------------------------------------------

/**
 * Build a SCIM error body (RFC 7644 §3.12). `status` is a *string* there, and
 * `scimType` is the machine-readable half an IdP branches on.
 */
const scimBadRequest = (detail: string, scimType?: string): S.ScimBadRequest =>
  new S.ScimBadRequest({
    schemas: [S.SCIM_ERROR_SCHEMA],
    status: "400",
    ...(scimType !== undefined && { scimType }),
    detail,
  });

const scimUnauthorized = (detail: string): S.ScimUnauthorized =>
  new S.ScimUnauthorized({ schemas: [S.SCIM_ERROR_SCHEMA], status: "401", detail });

const scimNotFound = (detail: string): S.ScimNotFound =>
  new S.ScimNotFound({ schemas: [S.SCIM_ERROR_SCHEMA], status: "404", detail });

const scimConflict = (detail: string): S.ScimConflict =>
  new S.ScimConflict({
    schemas: [S.SCIM_ERROR_SCHEMA],
    status: "409",
    scimType: "uniqueness",
    detail,
  });

/**
 * Log the real error and answer with a generic SCIM 500, so internals never
 * reach the IdP. The SCIM mirror of {@link internalServerError}.
 */
const scimInternalError = (
  e: ScimError | Errors.AuthError,
): Effect.Effect<never, S.ScimInternalError> =>
  Effect.logError("[effect-auth] internal error", e).pipe(
    Effect.flatMap(() =>
      Effect.fail(
        new S.ScimInternalError({
          schemas: [S.SCIM_ERROR_SCHEMA],
          status: "500",
          detail: "Internal server error",
        }),
      ),
    ),
  );

/** Translate a core {@link ScimError} into the wire body its status calls for. */
const scimFailure = (
  e: ScimError,
): Effect.Effect<
  never,
  S.ScimBadRequest | S.ScimUnauthorized | S.ScimNotFound | S.ScimConflict | S.ScimInternalError
> =>
  Match.value(e.status).pipe(
    Match.when(400, () => Effect.fail(scimBadRequest(e.message, e.scimType))),
    Match.when(401, () => Effect.fail(scimUnauthorized(e.message))),
    Match.when(404, () => Effect.fail(scimNotFound(e.message))),
    Match.when(409, () => Effect.fail(scimConflict(e.message))),
    Match.orElse(() => scimInternalError(e)),
  );

/** The catch-set every SCIM handler applies to a `ScimService` call. */
const scimCatch = {
  ScimError: scimFailure,
  AuthError: (e: Errors.AuthError) => scimInternalError(e),
} as const;

/**
 * Resolve the SCIM service *and* authenticate the request's bearer token.
 *
 * Two guards in one, because they are inseparable: without the service the
 * feature is not mounted (404, in SCIM's error shape), and with it every route
 * is gated on an organization's provisioning token. A missing, malformed, or
 * unknown token gets the same 401 — the service answers uniformly so a caller
 * cannot probe which tokens exist.
 */
const requireScim = Effect.fn("requireScim")(function* (
  request: HttpServerRequest.HttpServerRequest,
) {
  const service = yield* Effect.serviceOption(ScimService);
  if (Option.isNone(service)) {
    return yield* scimNotFound("SCIM provisioning is not enabled");
  }
  yield* noStore;
  const token = bearerToken(request);
  if (Option.isNone(token)) {
    return yield* scimUnauthorized("Missing SCIM provisioning token");
  }
  const connection = yield* service.value
    .authenticate(token.value)
    .pipe(Effect.catchTags(scimCatch));
  return { service: service.value, connection };
});

/** The discovery documents are static, so resolving the service is the only gate. */
const requireScimService = Effect.fn("requireScimService")(function* () {
  const service = yield* Effect.serviceOption(ScimService);
  if (Option.isNone(service)) {
    return yield* scimNotFound("SCIM provisioning is not enabled");
  }
  return service.value;
});

const scimMeta = (
  resourceType: string,
  baseUrl: string,
  id: string,
  createdAt: DateTime.Utc,
  updatedAt: DateTime.Utc,
): S.ScimMetaView => ({
  resourceType,
  created: DateTime.formatIso(createdAt),
  lastModified: DateTime.formatIso(updatedAt),
  location: `${baseUrl}/${resourceType}s/${id}`,
});

const encodeScimUser = (resource: ScimUserResource, baseUrl: string): S.ScimUserView => ({
  schemas: [S.SCIM_USER_SCHEMA],
  id: resource.id,
  ...(resource.externalId !== undefined && { externalId: resource.externalId }),
  userName: resource.userName,
  ...(resource.displayName !== undefined && { displayName: resource.displayName }),
  emails: resource.emails.map((email) => ({
    value: email.value,
    ...(email.primary !== undefined && { primary: email.primary }),
    ...(email.type !== undefined && { type: email.type }),
  })),
  active: resource.active,
  meta: scimMeta("User", baseUrl, resource.id, resource.createdAt, resource.updatedAt),
});

const encodeScimGroup = (resource: ScimGroupResource, baseUrl: string): S.ScimGroupView => ({
  schemas: [S.SCIM_GROUP_SCHEMA],
  id: resource.id,
  displayName: resource.displayName,
  members: resource.members.map((member) => ({ value: member.value })),
  meta: scimMeta("Group", baseUrl, resource.id, resource.createdAt, resource.updatedAt),
});

/** An optional integer query parameter: `None` when absent or blank, a `400` when not an integer. */
const integerParameter = (
  name: string,
  raw?: string,
): Effect.Effect<Option.Option<number>, S.ScimBadRequest> => {
  if (raw === undefined || raw.trim() === "") return Effect.succeedNone;
  const value = Number(raw);
  return Number.isInteger(value)
    ? Effect.succeedSome(value)
    : Effect.fail(scimBadRequest(`${name} must be an integer`, "invalidValue"));
};

/**
 * SCIM list parameters arrive as query strings. `startIndex` and `count` must
 * be integers; anything else is a client bug worth reporting rather than
 * silently coercing to a surprising page.
 */
const scimListQuery = (query: {
  readonly filter?: string;
  readonly startIndex?: string;
  readonly count?: string;
}): Effect.Effect<ScimListQuery, S.ScimBadRequest> =>
  Effect.zipWith(
    integerParameter("startIndex", query.startIndex),
    integerParameter("count", query.count),
    (startIndex, count) => ({
      ...(query.filter !== undefined && query.filter !== "" && { filter: query.filter }),
      ...(Option.isSome(startIndex) && { startIndex: startIndex.value }),
      ...(Option.isSome(count) && { count: count.value }),
    }),
  );

/** Fold Okta's `name` sub-attributes into a display name when it sent no `displayName`. */
const scimDisplayName = (payload: S.ScimUserPayload): Option.Option<string> => {
  if (payload.displayName !== undefined && payload.displayName.trim() !== "") {
    return Option.some(payload.displayName);
  }
  const name = payload.name;
  if (name === undefined) return Option.none();
  if (name.formatted !== undefined && name.formatted.trim() !== "") {
    return Option.some(name.formatted);
  }
  const parts = [name.givenName, name.familyName].filter(
    (part): part is string => part !== undefined && part.trim() !== "",
  );
  return Arr.isReadonlyArrayEmpty(parts) ? Option.none() : Option.some(parts.join(" "));
};

const toScimUserInput = (payload: S.ScimUserPayload): ScimUserInput => {
  const displayName = scimDisplayName(payload);
  return {
    userName: payload.userName,
    ...(Option.isSome(displayName) && { displayName: displayName.value }),
    ...(payload.externalId !== undefined && { externalId: payload.externalId }),
    ...(payload.emails !== undefined && {
      emails: payload.emails.map((email) => ({
        value: email.value,
        ...(email.primary !== undefined && { primary: email.primary }),
        ...(email.type !== undefined && { type: email.type }),
      })),
    }),
    ...(payload.active !== undefined && { active: payload.active }),
  };
};

const toScimGroupInput = (payload: S.ScimGroupPayload): ScimGroupInput => ({
  displayName: payload.displayName,
  ...(payload.members !== undefined && {
    members: payload.members.map((member) => ({ value: member.value })),
  }),
});

/**
 * `GET /ServiceProviderConfig` (RFC 7643 §5) — what this server supports.
 *
 * Everything advertised here is implemented, and everything implemented is
 * advertised: `patch` yes, `filter` yes (with `maxResults`), and `bulk`,
 * `changePassword`, `sort` and `etag` all off, because pretending otherwise is
 * how provisioning silently half-works.
 */
const scimServiceProviderConfig = (baseUrl: string, maxResults: number): S.ScimDocumentView => ({
  schemas: [S.SCIM_SERVICE_PROVIDER_CONFIG_SCHEMA],
  documentationUri: "https://datatracker.ietf.org/doc/html/rfc7644",
  patch: { supported: true },
  bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
  filter: { supported: true, maxResults },
  changePassword: { supported: false },
  sort: { supported: false },
  etag: { supported: false },
  authenticationSchemes: [
    {
      type: "oauthbearertoken",
      name: "OAuth Bearer Token",
      description:
        "Authentication with the organization's SCIM provisioning token, sent as " +
        "`Authorization: Bearer <token>`.",
      specUri: "https://datatracker.ietf.org/doc/html/rfc6750",
      primary: true,
    },
  ],
  meta: {
    resourceType: "ServiceProviderConfig",
    location: `${baseUrl}/ServiceProviderConfig`,
  },
});

/** `GET /ResourceTypes` (RFC 7643 §6) — the two resources this server exposes. */
const scimResourceTypes = (baseUrl: string): S.ScimDocumentView => {
  const resource = (name: string, endpoint: string, schema: string) => ({
    schemas: [S.SCIM_RESOURCE_TYPE_SCHEMA],
    id: name,
    name,
    endpoint,
    description: `${name} resource`,
    schema,
    meta: {
      resourceType: "ResourceType",
      location: `${baseUrl}/ResourceTypes/${name}`,
    },
  });
  const resources = [
    resource("User", "/Users", S.SCIM_USER_SCHEMA),
    resource("Group", "/Groups", S.SCIM_GROUP_SCHEMA),
  ];
  return {
    schemas: [S.SCIM_LIST_RESPONSE_SCHEMA],
    totalResults: resources.length,
    startIndex: 1,
    itemsPerPage: resources.length,
    Resources: resources,
  };
};

const attribute = (
  name: string,
  type: string,
  options: {
    readonly multiValued?: boolean;
    readonly required?: boolean;
    readonly uniqueness?: string;
    readonly mutability?: string;
    readonly subAttributes?: ReadonlyArray<unknown>;
  } = {},
) => ({
  name,
  type,
  multiValued: options.multiValued ?? false,
  required: options.required ?? false,
  caseExact: false,
  mutability: options.mutability ?? "readWrite",
  returned: "default",
  uniqueness: options.uniqueness ?? "none",
  ...(options.subAttributes !== undefined && { subAttributes: options.subAttributes }),
});

/**
 * `GET /Schemas` (RFC 7643 §7) — the attributes of the two resources, limited
 * to the ones this server actually reads and writes.
 */
const scimSchemas = (baseUrl: string): S.ScimDocumentView => {
  const resources = [
    {
      id: S.SCIM_USER_SCHEMA,
      name: "User",
      description: "SCIM core User",
      attributes: [
        attribute("userName", "string", { required: true, uniqueness: "server" }),
        attribute("displayName", "string"),
        attribute("externalId", "string"),
        attribute("active", "boolean"),
        attribute("emails", "complex", {
          multiValued: true,
          subAttributes: [
            attribute("value", "string"),
            attribute("primary", "boolean"),
            attribute("type", "string"),
          ],
        }),
      ],
      meta: { resourceType: "Schema", location: `${baseUrl}/Schemas/${S.SCIM_USER_SCHEMA}` },
    },
    {
      id: S.SCIM_GROUP_SCHEMA,
      name: "Group",
      description: "SCIM core Group",
      attributes: [
        attribute("displayName", "string", { required: true }),
        attribute("members", "complex", {
          multiValued: true,
          subAttributes: [attribute("value", "string", { mutability: "immutable" })],
        }),
      ],
      meta: { resourceType: "Schema", location: `${baseUrl}/Schemas/${S.SCIM_GROUP_SCHEMA}` },
    },
  ];

  return {
    schemas: [S.SCIM_LIST_RESPONSE_SCHEMA],
    totalResults: resources.length,
    startIndex: 1,
    itemsPerPage: resources.length,
    Resources: resources,
  };
};

/**
 * Layer implementing the `scim` group handlers.
 *
 * Every route resolves `ScimService` optionally, so a deployment that never
 * provisions answers `404` here and pays nothing for the feature.
 */
export const scimGroupLayer = HttpApiBuilder.group(AuthApi, "scim", (handlers) =>
  handlers
    .handle("scimCreateUser", ({ payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .createUser(scim.connection, toScimUserInput(payload))
          .pipe(Effect.catchTags(scimCatch));
        return encodeScimUser(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimListUsers", ({ query, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const listQuery = yield* scimListQuery(definedKeys(query));
        const page = yield* scim.service
          .listUsers(scim.connection, listQuery)
          .pipe(Effect.catchTags(scimCatch));
        return {
          schemas: [S.SCIM_LIST_RESPONSE_SCHEMA],
          totalResults: page.totalResults,
          startIndex: page.startIndex,
          itemsPerPage: page.itemsPerPage,
          Resources: page.resources.map((resource) =>
            encodeScimUser(resource, scim.service.baseUrl),
          ),
        };
      }),
    )
    .handle("scimGetUser", ({ params, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .getUser(scim.connection, params.id)
          .pipe(Effect.catchTags(scimCatch));
        return encodeScimUser(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimReplaceUser", ({ params, payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .replaceUser(scim.connection, params.id, toScimUserInput(payload))
          .pipe(Effect.catchTags(scimCatch));
        return encodeScimUser(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimPatchUser", ({ params, payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .patchUser(scim.connection, params.id, Arr.map(payload.Operations, definedKeys))
          .pipe(Effect.catchTags(scimCatch));
        return encodeScimUser(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimDeleteUser", ({ params, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        yield* scim.service
          .deactivateUser(scim.connection, params.id)
          .pipe(Effect.catchTags(scimCatch));
      }),
    )
    .handle("scimCreateGroup", ({ payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .createGroup(scim.connection, toScimGroupInput(payload))
          .pipe(Effect.catchTags(scimCatch));
        return encodeScimGroup(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimListGroups", ({ query, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const listQuery = yield* scimListQuery(definedKeys(query));
        const page = yield* scim.service
          .listGroups(scim.connection, listQuery)
          .pipe(Effect.catchTags(scimCatch));
        return {
          schemas: [S.SCIM_LIST_RESPONSE_SCHEMA],
          totalResults: page.totalResults,
          startIndex: page.startIndex,
          itemsPerPage: page.itemsPerPage,
          Resources: page.resources.map((resource) =>
            encodeScimGroup(resource, scim.service.baseUrl),
          ),
        };
      }),
    )
    .handle("scimGetGroup", ({ params, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .getGroup(scim.connection, params.id)
          .pipe(Effect.catchTags(scimCatch));
        return encodeScimGroup(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimReplaceGroup", ({ params, payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .replaceGroup(scim.connection, params.id, toScimGroupInput(payload))
          .pipe(Effect.catchTags(scimCatch));
        return encodeScimGroup(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimPatchGroup", ({ params, payload, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        const resource = yield* scim.service
          .patchGroup(scim.connection, params.id, Arr.map(payload.Operations, definedKeys))
          .pipe(Effect.catchTags(scimCatch));
        return encodeScimGroup(resource, scim.service.baseUrl);
      }),
    )
    .handle("scimDeleteGroup", ({ params, request }) =>
      Effect.gen(function* () {
        const scim = yield* requireScim(request);
        yield* scim.service
          .deleteGroup(scim.connection, params.id)
          .pipe(Effect.catchTags(scimCatch));
      }),
    )
    .handle("scimServiceProviderConfig", () =>
      Effect.map(requireScimService(), (service) =>
        scimServiceProviderConfig(service.baseUrl, service.maxPageSize),
      ),
    )
    .handle("scimResourceTypes", () =>
      Effect.map(requireScimService(), (service) => scimResourceTypes(service.baseUrl)),
    )
    .handle("scimSchemas", () =>
      Effect.map(requireScimService(), (service) => scimSchemas(service.baseUrl)),
    ),
);

/**
 * Encode a user for the wire with the derived `email`/`emailVerified`
 * convenience fields resolved from the identifier store. Enrichment is
 * fail-soft: when the identifier lookup errors the fields are simply omitted
 * (with a warning) rather than failing a flow that already succeeded.
 */
const encodeUserView = (user: Types.User): Effect.Effect<S.UserView, never, IdentifierStore> =>
  Effect.flatMap(clientUser(user), (visible) =>
    Effect.map(userIdentifiers(visible), (list) => S.encodeUser(visible, list)),
  );

/**
 * A `validateSession` failure as the HTTP tier answers it. A refusal
 * (no such session, an expired one, a user that no longer exists, a ban, or a
 * hook that denies) is `Unauthorized`; a store or infrastructure fault stays an
 * `AuthError`, which the caller answers as a logged `500` (or, on an optional
 * route, a degrade the app asked for). A fault is never a `401`: the browser
 * client reads `401` as signed out, so a database blip would sign everyone out.
 *
 * @internal
 */
export const sessionValidationFailure = (
  error: Effect.Error<ReturnType<(typeof SessionService.Service)["validateSession"]>>,
): Effect.Effect<never, S.Unauthorized | AuthError> =>
  Match.value(error).pipe(
    Match.tag("AuthError", (fault) => Effect.fail(fault)),
    Match.tag("UserBannedError", (banned) =>
      resolveMessage(banned.code, banned.message).pipe(
        Effect.flatMap((message) =>
          Effect.fail(new S.Unauthorized({ message, code: banned.code })),
        ),
      ),
    ),
    Match.orElse(() => Effect.fail(new S.Unauthorized({ message: "Invalid or expired session" }))),
  );

/**
 * Resolve the authenticated session or fail with 401 (a logged 500 when the
 * session or user store faults), preferring the signed
 * cache cookie (no store read) when the cache is enabled and the cookie is
 * valid; otherwise validating against the session store. `cacheHit` lets
 * callers decide whether to (re)issue the cache cookie; `token` is the raw
 * token the request presented, for the calls that need the credential itself
 * (signing it out). The resolved session carries only its stored id.
 *
 * A machine-class session (the device grant's) is refused with `403`: the
 * tier denies it by default, and only the routes that call
 * {@link resolveAnySession} (reading the current session, and
 * `POST /api-keys` under its grant's scope) admit it.
 */
const resolveSession = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): Effect.Effect<
  {
    readonly resolved: Types.SessionWithUser;
    readonly cacheHit: boolean;
    readonly token: string;
  },
  S.Unauthorized | S.Forbidden | S.InternalServerError,
  SessionService | Hooks | HttpServerRequest.HttpServerRequest
> =>
  resolveAnySession(request, cfg).pipe(
    Effect.tap(({ resolved }) => requireInteractiveCredential(resolved.session)),
  );

/**
 * {@link resolveSession} admitting a machine-class session too: the allow-list
 * of routes a device grant's session reaches. Add a route here only when a
 * device may do it without the user present.
 */
const resolveAnySession = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): Effect.Effect<
  {
    readonly resolved: Types.SessionWithUser;
    readonly cacheHit: boolean;
    readonly token: string;
  },
  S.Unauthorized | S.InternalServerError,
  SessionService | Hooks | HttpServerRequest.HttpServerRequest
> =>
  Effect.gen(function* () {
    // Whatever a handler renders after this is the caller's own (RFC 9111
    // protects only requests carrying `Authorization`, not a cookie).
    yield* noStore;
    const presented = sessionIdFromRequest(request, cfg);
    if (Option.isNone(presented)) {
      return yield* new S.Unauthorized({ message: "Not authenticated" });
    }
    const token = presented.value;
    const cached = request.cookies[dataCookieName(cfg)];
    if (Option.isSome(cfg.cache) && cached !== undefined) {
      const resolved = yield* decodeSessionCacheCookie(
        cached,
        cfg.cache.value,
        yield* Clock.currentTimeMillis,
        yield* sessionIds(token),
        yield* sessionCacheGateAttributes,
      ).pipe(PlatformCrypto.provide);
      if (Option.isSome(resolved)) return { resolved: resolved.value, cacheHit: true, token };
    }
    const sessionManager = yield* SessionService;
    const validated = yield* sessionManager
      .validateSession(token)
      .pipe(
        Effect.catch(sessionValidationFailure),
        Effect.catchTag("AuthError", internalServerError),
      );
    return { resolved: yield* carryReissued(cfg, token, validated), cacheHit: false, token };
  });

/** {@link resolveSession}'s session and user alone. */
const requireSession = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): Effect.Effect<
  Types.SessionWithUser,
  S.Unauthorized | S.Forbidden | S.InternalServerError,
  SessionService | Hooks | HttpServerRequest.HttpServerRequest
> => resolveSession(request, cfg).pipe(Effect.map((r) => r.resolved));

/**
 * `403` (`REAUTHENTICATION_REQUIRED`) unless `session` signed in or
 * re-authenticated (`POST /reauthentications`) within
 * `Reauthentication.ReauthenticationMaxAge` (five minutes by default). The
 * caller has already settled the session's class and impersonation, so
 * this asks only when.
 */
const requireRecentSignIn = (
  session: Types.Session,
  message: string,
): Effect.Effect<void, S.Forbidden> =>
  Effect.gen(function* () {
    const maxAge = yield* Reauthentication.ReauthenticationMaxAge;
    const now = yield* Clock.currentTimeMillis;
    if (now - Reauthentication.authenticationOf(session).at > maxAge) {
      return yield* new S.Forbidden({ message, code: ErrorCode.REAUTHENTICATION_REQUIRED });
    }
    return yield* Effect.void;
  });

/**
 * Fail with `Forbidden` unless the caller's session is `"interactive"`: the
 * class recorded on the session when it was issued
 * (`sessionCredentialClass`), never the header or cookie that carried its
 * token. {@link resolveSession} applies it to every route that does not
 * admit a machine-issued session (the device grant).
 */
const requireInteractiveCredential = (session: Types.Session): Effect.Effect<void, S.Forbidden> =>
  Types.sessionCredentialClass(session) === "interactive"
    ? Effect.void
    : Effect.fail(
        new S.Forbidden({
          message: "This operation requires an interactive session",
          code: ErrorCode.INTERACTIVE_SESSION_REQUIRED,
        }),
      );

/**
 * Attach a new session to a JSON `AuthSuccess` response (whose body names no
 * session at all). When the last-login-method hint is enabled and `method` is
 * given, also (re)writes the non-httpOnly `${name}_last_method` cookie.
 *
 * When `rememberMe` is `false`, a browser-session cookie is emitted (no
 * `Max-Age`/`Expires`) so the cookie is cleared when the browser closes.
 * The server-side session lifetime is unchanged; orphaned sessions expire via
 * the normal idle/absolute-lifetime checks.
 */
/**
 * Answer an identity-provider callback: the session cookie, or, when the
 * second-factor gate stopped the sign-in, the challenge in `secondFactor`
 * (`no-store`, like every answer that hands one over) and no cookie.
 */
const answerIdpSignIn = (
  result: { readonly user: Types.User } & SessionOrChallenge,
  cfg: ResolvedCookieConfig,
  method: string,
) =>
  Effect.gen(function* () {
    const body: S.AuthSuccess = {
      user: yield* encodeUserView(result.user),
      needsEmailVerification: false,
      ...(result.secondFactor !== undefined && {
        secondFactor: {
          token: result.secondFactor.token,
          expiresAt: DateTime.toEpochMillis(result.secondFactor.expiresAt),
        },
      }),
    };
    if (result.session !== undefined) return yield* withSessionCookie(body, result, cfg, method);
    yield* noStore;
    return yield* HttpServerResponse.json(body).pipe(Effect.orDie);
  });

const withSessionCookie = (
  body: S.AuthSuccess,
  issued: Types.IssuedSession,
  cfg: ResolvedCookieConfig,
  method?: string,
  rememberMe?: boolean,
) =>
  Effect.gen(function* () {
    const json = yield* HttpServerResponse.json(body);
    return yield* decorateSessionResponse(json, issued, cfg, method, rememberMe);
  }).pipe(Effect.orDie);

/**
 * Carry a new session on `response`: the session cookie (a browser-session one
 * when `rememberMe` is `false`), the device's multi-session list, the
 * last-login-method hint and, in bearer mode, the `set-auth-token` header.
 * These headers are the only places the raw token is written. The
 * response is marked `no-store`.
 */
const decorateSessionResponse = (
  json: HttpServerResponse.HttpServerResponse,
  { session, token }: Types.IssuedSession,
  cfg: ResolvedCookieConfig,
  method?: string,
  rememberMe?: boolean,
) =>
  Effect.gen(function* () {
    const cookieOpts =
      rememberMe === false
        ? sessionOnlyCookieOptions(cfg)
        : sessionCookieOptions(cfg, session.expiresAt);
    let response = yield* HttpServerResponse.setCookie(json, cfg.name, token, cookieOpts);
    // Multi-session: append the new session to the device's session list (the
    // primary cookie remains the active session), capped to `maximumSessions`.
    if (Option.isSome(cfg.multiSession)) {
      const request = yield* HttpServerRequest.HttpServerRequest;
      const existing = readDeviceSessionIds(request, cfg).filter((id) => id !== token);
      const ids = [...existing, token].slice(-cfg.multiSession.value.maximumSessions);
      response = yield* HttpServerResponse.setCookie(
        response,
        multiCookieName(cfg),
        ids.join("."),
        cookieOpts,
      );
    }
    // Last-login-method hint: a page-readable cookie login UIs use to
    // highlight the user's previous sign-in method.
    if (Option.isSome(cfg.lastLoginMethod) && method !== undefined) {
      response = yield* HttpServerResponse.setCookie(
        response,
        lastMethodCookieName(cfg),
        method,
        lastMethodCookieOptions(cfg, cfg.lastLoginMethod.value.maxAge),
      );
    }
    // Bearer mode: emit the raw session token in a response header so
    // native/mobile/CLI clients can obtain it without cookie support.
    // "always" → every session-issuing response carries the header.
    // "opt-in" → only when the client sent x-use-bearer: 1.
    if (cfg.bearerMode !== false) {
      let emitBearer = cfg.bearerMode === "always";
      if (!emitBearer) {
        const request = yield* HttpServerRequest.HttpServerRequest;
        emitBearer = request.headers["x-use-bearer"] === "1";
      }
      if (emitBearer) {
        response = HttpServerResponse.setHeader(response, BEARER_TOKEN_HEADER, token);
      }
    }
    // Device-bound sessions: ask the browser to bind the new session.
    response = yield* offerDeviceBinding(response, session.id);
    return withNoStore(response);
  }).pipe(Effect.orDie);

/** A credential `validateSession` replaced: the token presented and its replacement. */
interface Reissue {
  readonly presented: string;
  readonly issued: Types.IssuedSession;
}

/**
 * Carry the credentials `validateSession` replaced on the response: the
 * session cookie when the request carried a replaced token there, its place
 * in the device's multi-session list, and the `set-auth-token` header when
 * the request presented it as a bearer token (bearer mode on) or bearer mode is
 * `"always"`. Marked `no-store`, like every response that sets a cookie. A
 * backend whose credential changes as it is read (a sealed cookie holding a
 * refreshed access token) needs it, or the next request presents the spent
 * one. One call carries every reissue of a request, so the list is written
 * once.
 */
const reissueSessionCredentials = (
  cfg: ResolvedCookieConfig,
  reissues: ReadonlyArray<Reissue>,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  HttpEffect.appendPreResponseHandler((request, response) =>
    Effect.gen(function* () {
      const replaced = (token: string) => reissues.find((r) => r.presented === token);
      let next = response;
      const cookieToken = request.cookies[cfg.name];
      const fromCookie = cookieToken === undefined ? undefined : replaced(cookieToken);
      if (fromCookie !== undefined) {
        next = yield* HttpServerResponse.setCookie(
          next,
          cfg.name,
          fromCookie.issued.token,
          sessionCookieOptions(cfg, fromCookie.issued.session.expiresAt),
        );
      }
      const listed = readDeviceSessionIds(request, cfg);
      const latest = reissues.at(-1);
      if (
        Option.isSome(cfg.multiSession) &&
        latest !== undefined &&
        listed.some((id) => replaced(id) !== undefined)
      ) {
        next = yield* HttpServerResponse.setCookie(
          next,
          multiCookieName(cfg),
          listed.map((id) => replaced(id)?.issued.token ?? id).join("."),
          sessionCookieOptions(cfg, latest.issued.session.expiresAt),
        );
      }
      const presentedToken = sessionIdFromRequest(request, cfg);
      const primary = Option.isNone(presentedToken) ? undefined : replaced(presentedToken.value);
      const bearer = primary !== undefined && !Option.contains(presentedToken, cookieToken);
      if (
        primary !== undefined &&
        (cfg.bearerMode === "always" ||
          (cfg.bearerMode === "opt-in" && (bearer || request.headers["x-use-bearer"] === "1")))
      ) {
        next = HttpServerResponse.setHeader(next, BEARER_TOKEN_HEADER, primary.issued.token);
      }
      return withNoStore(next);
    }).pipe(Effect.orDie),
  );

/**
 * The session and user of a validation, with any reissued credential carried
 * on the response ({@link reissueSessionCredentials}) and left out of the
 * value, so no handler can put it in a body.
 *
 * @internal
 */
export const carryReissued = (
  cfg: ResolvedCookieConfig,
  presented: string,
  { session, user, reissued }: Types.ValidatedSession,
): Effect.Effect<Types.SessionWithUser, never, HttpServerRequest.HttpServerRequest> =>
  reissued === undefined
    ? Effect.succeed({ session, user })
    : Effect.as(reissueSessionCredentials(cfg, [{ presented, issued: reissued }]), {
        session,
        user,
      });

// -----------------------------------------------------------------------------
// Web handler
// -----------------------------------------------------------------------------

/**
 * Runtime-agnostic platform services required by the HttpApi router. We never
 * serve files, so a no-op `FileSystem` suffices; it is both provided to
 * `HttpPlatform` and exposed in the output (the router requires `FileSystem`
 * directly too).
 */
const PlatformLayer = Layer.mergeAll(Etag.layer, Path.layer, HttpPlatform.layer).pipe(
  Layer.provideMerge(FileSystem.layerNoop({})),
);

// ---------------------------------------------------------------------------
// Per-endpoint IP rate limiting (HTTP layer)
// ---------------------------------------------------------------------------

/**
 * A single per-endpoint IP rate-limit rule.
 *
 * `path` names an endpoint by its path template, as the OpenAPI document
 * writes it (`"/sessions"`, `"/sso/saml/acs/{providerId}"`; the router's
 * `:providerId` form is accepted too), or is a `RegExp` tested against that
 * template. The rule is checked once the router has matched the request to an
 * endpoint, against the endpoint it matched, never against the raw request
 * path: the router is case-insensitive and ignores trailing and duplicate
 * slashes and percent-encoding, so `/Sessions/`, `//sessions` and
 * `/%73essions` all reach `POST /sessions` and all count under its rule.
 * Paths are relative to the mount `prefix`, as the endpoints are.
 *
 * `methods` limits the rule to specific HTTP methods (default: all methods).
 *
 * Each rule counts in one bucket per client address, whatever endpoint matched
 * it: a regex rule shares its bucket across every endpoint it matches, so a
 * caller cannot reset its count by varying the path.
 */
export interface EndpointRateLimitRule {
  readonly path: string | RegExp;
  /** HTTP methods this rule applies to (uppercase). Default: all. */
  readonly methods?: ReadonlyArray<string>;
  readonly maxRequests: number;
  /** The fixed window `maxRequests` counts in (a number is milliseconds). */
  readonly window: Duration.Input;
  /** How long a caller past the limit is refused (a number is milliseconds). */
  readonly blockDuration?: Duration.Input;
}

/**
 * IP rate-limiting configuration for the HTTP layer.
 *
 * When `rules` is omitted, {@link defaultEndpointRules} is used — sane
 * defaults for all sensitive auth endpoints.
 */
export interface HttpIPRateLimitConfig {
  /**
   * Declarative rule set. First matching rule (in order) wins.
   * Omit to use the built-in defaults for all sensitive endpoints.
   */
  readonly rules?: ReadonlyArray<EndpointRateLimitRule>;
  /**
   * What a rate-limit store error does to the request.
   * `"fail-closed"` (default): the request is refused with a logged `500`, so
   * a limiter outage, or one an attacker can induce, never removes the limits.
   * `"fail-open"`: the error is logged and the request proceeds unlimited
   * (availability over abuse protection), as `AccountLockoutPlugin`'s option.
   */
  readonly onStoreError?: "fail-closed" | "fail-open";
  /**
   * How many leading bits of an IPv6 address make one client: every address
   * in that prefix counts in one bucket, so a customer's /64 cannot mint a
   * fresh budget per address. An integer from 1 to 128; `128` keys each
   * address on its own. IPv4 addresses are keyed as they are. Default `64`.
   * Any other value makes `make` throw `RateLimiterConfigError`.
   */
  readonly ipv6PrefixLength?: number;
}

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;

/** A `POST` rule for `path`: `maxRequests` per `window`, then a `blockDuration` block. */
const postRule = (
  path: string,
  maxRequests: number,
  window: Duration.Input,
  blockDuration: Duration.Input,
): EndpointRateLimitRule => ({ path, methods: ["POST"], maxRequests, window, blockDuration });

/**
 * Sane default IP rate-limit rules applied to sensitive auth endpoints: every
 * unauthenticated endpoint that sends a message, writes a row, makes an
 * outbound call or verifies a secret, and the authenticated ones that hash a
 * password or check a second factor. `Http.make` applies them unless
 * it is given `ipRateLimit: false` or rules of its own.
 *
 * | Endpoint(s)                                                    | Limit   | Window | Block  |
 * |----------------------------------------------------------------|---------|--------|--------|
 * | `POST /sessions` (every sign-in method)                        | 10 req  | 15 min | 30 min |
 * | `POST /users` (sign-up)                                        | 5 req   | 1 hr   | 24 hr  |
 * | `POST /otp-challenges` (email / SMS code, link)                | 5 req   | 10 min | 30 min |
 * | `POST /password-resets`                                        | 5 req   | 1 hr   | 2 hr   |
 * | `POST /email-verifications`                                    | 5 req   | 1 hr   | 2 hr   |
 * | `POST /password-resets/redemptions`                            | 10 req  | 15 min | 30 min |
 * | `POST /email-verifications/redemptions`                        | 10 req  | 15 min | 30 min |
 * | `POST /email-changes/redemptions`                              | 10 req  | 15 min | 30 min |
 * | `POST /account-deletions/redemptions`                          | 10 req  | 15 min | 30 min |
 * | `POST /second-factor-challenges/verifications`                 | 10 req  | 5 min  | 30 min |
 * | `PATCH /users/me/password` (change password)                   | 10 req  | 15 min | 30 min |
 * | `POST /email-changes` (re-authenticates with the password)     | 10 req  | 15 min | 30 min |
 * | `POST /reauthentications` (password or code)                   | 10 req  | 15 min | 30 min |
 * | `POST`, `PATCH`, `DELETE /multi-factor-enrollments[/current]`  | 10 req  | 15 min | 30 min |
 * | `POST /backup-code-sets` (regenerate backup codes)             | 10 req  | 15 min | 30 min |
 * | `POST /google-one-tap-nonces`                                  | 20 req  | 10 min | 30 min |
 * | `POST /device/code`                                            | 10 req  | 10 min | 30 min |
 * | `POST /device/token` (polling)                                 | 300 req | 15 min | 15 min |
 * | `POST /device-authorizations/lookups`                          | 20 req  | 10 min | 30 min |
 * | `POST /device-authorizations/decisions` (approve, deny)        | 20 req  | 10 min | 30 min |
 * | `POST /sso-authorizations` (SSO sign-in)                       | 20 req  | 10 min | 30 min |
 * | `POST /sso/callback`, `POST /sso/saml/acs/{providerId}`        | 20 req  | 10 min | 30 min |
 * | `POST /oauth2/token`                                           | 60 req  | 1 min  | 5 min  |
 * | `POST /oauth2/revoke`                                          | 60 req  | 1 min  | 5 min  |
 * | `POST /register` (dynamic client registration)                 | 10 req  | 1 hr   | 1 hr   |
 * | `GET`, `PUT`, `DELETE /register/{clientId}` (RFC 7592)         | 20 req  | 10 min | 30 min |
 * | `GET /oauth2/userinfo`                                         | 60 req  | 1 min  | 5 min  |
 * | `GET /api-keys/current` (API-key resolution)                   | 300 req | 1 min  | 5 min  |
 * | every `/scim/v2/…` route (SCIM provisioning)                   | 600 req | 1 min  | 5 min  |
 *
 * Endpoints named on one row share one bucket.
 */
export const defaultEndpointRules: ReadonlyArray<EndpointRateLimitRule> = [
  postRule("/sessions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/users", 5, HOUR_MS, 24 * HOUR_MS),
  postRule("/otp-challenges", 5, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/password-resets", 5, HOUR_MS, 2 * HOUR_MS),
  postRule("/email-verifications", 5, HOUR_MS, 2 * HOUR_MS),
  postRule("/password-resets/redemptions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/email-verifications/redemptions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/email-changes/redemptions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/account-deletions/redemptions", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/second-factor-challenges/verifications", 10, 5 * MINUTE_MS, 30 * MINUTE_MS),
  // The authenticated endpoints that hash a password or check a second factor.
  {
    path: "/users/me/password",
    methods: ["PATCH"],
    maxRequests: 10,
    window: 15 * MINUTE_MS,
    blockDuration: 30 * MINUTE_MS,
  },
  {
    path: /^\/multi-factor-enrollments(\/current)?$/,
    methods: ["POST", "PATCH", "DELETE"],
    maxRequests: 10,
    window: 15 * MINUTE_MS,
    blockDuration: 30 * MINUTE_MS,
  },
  postRule("/backup-code-sets", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/email-changes", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/reauthentications", 10, 15 * MINUTE_MS, 30 * MINUTE_MS),
  // Unauthenticated endpoints that write a store row or call out.
  postRule("/google-one-tap-nonces", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/passkey-sign-ins", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/device/code", 10, 10 * MINUTE_MS, 30 * MINUTE_MS),
  // A device polls every few seconds until the user decides.
  postRule("/device/token", 300, 15 * MINUTE_MS, 15 * MINUTE_MS),
  postRule("/device-authorizations/lookups", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/device-authorizations/decisions", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  postRule("/sso-authorizations", 20, 10 * MINUTE_MS, 30 * MINUTE_MS),
  {
    path: /^\/sso\/(callback|saml\/acs\/\{providerId\})$/,
    methods: ["POST"],
    maxRequests: 20,
    window: 10 * MINUTE_MS,
    blockDuration: 30 * MINUTE_MS,
  },
  postRule("/oauth2/token", 60, MINUTE_MS, 5 * MINUTE_MS),
  // RFC 7009 revocation verifies the client's secret on each call.
  postRule("/oauth2/revoke", 60, MINUTE_MS, 5 * MINUTE_MS),
  // RFC 7591 dynamic client registration is open to anonymous callers.
  postRule("/register", 10, HOUR_MS, HOUR_MS),
  // RFC 7592 management verifies the registration access token on each call.
  {
    path: /^\/register\/\{clientId\}$/,
    methods: ["GET", "PUT", "DELETE"],
    maxRequests: 20,
    window: 10 * MINUTE_MS,
    blockDuration: 30 * MINUTE_MS,
  },
  // Verifies an access token; a relying party calls it once per sign-in.
  {
    path: "/oauth2/userinfo",
    methods: ["GET"],
    maxRequests: 60,
    window: MINUTE_MS,
    blockDuration: 5 * MINUTE_MS,
  },
  // Verifies a secret on every call; a machine caller resolves its key per
  // request, so the window is short and generous. Like every rule it counts
  // each request before the handler runs, refused and resolved alike, and a
  // request it refuses never reaches the key (no use spent).
  {
    path: "/api-keys/current",
    methods: ["GET"],
    maxRequests: 300,
    window: MINUTE_MS,
    blockDuration: 5 * MINUTE_MS,
  },
  // Every SCIM route verifies the connection's token. An IdP's sync arrives
  // in bursts from a few addresses, so the window is short and generous.
  {
    path: /^\/scim\/v2\//,
    maxRequests: 600,
    window: MINUTE_MS,
    blockDuration: 5 * MINUTE_MS,
  },
];

/**
 * A path template as the OpenAPI document writes it: the router's `:name`
 * parameters (with any regex constraint or `?`) become `{name}`.
 */
const openApiTemplate = (path: string): string =>
  path.replaceAll(/:(\w+)(?:\([^)]*\))?\??/g, "{$1}");

const matchesEndpointRule = (
  rule: EndpointRateLimitRule,
  template: string,
  method: string,
): boolean => {
  if (rule.methods !== undefined && !rule.methods.includes(method)) return false;
  return P.isString(rule.path) ? openApiTemplate(rule.path) === template : rule.path.test(template);
};

/**
 * The rate-limit bucket a rule counts in: its path. A pattern rule keeps one
 * bucket for every endpoint it matches, so varying the path (an id in it, say)
 * never earns a caller a fresh bucket.
 */
const ruleKey = (rule: EndpointRateLimitRule): string =>
  P.isString(rule.path) ? openApiTemplate(rule.path) : `pattern:${rule.path.source}`;

const findEndpointRule = (
  rules: ReadonlyArray<EndpointRateLimitRule>,
  template: string,
  method: string,
): Option.Option<EndpointRateLimitRule> =>
  Arr.findFirst(rules, (rule) => matchesEndpointRule(rule, template, method));

/** The 429 a request to a limited endpoint gets when no `RateLimiter` is in scope. */
const noRateLimiterResponse = (): Effect.Effect<HttpServerResponse.HttpServerResponse> =>
  Effect.logError(
    "[effect-auth] ipRateLimit is configured with no RateLimiter in services; the request is refused",
  ).pipe(Effect.as(HttpServerResponse.jsonUnsafe({ message: NO_RATE_LIMITER }, { status: 429 })));

/**
 * Count one request under `rule` for the caller's address, and answer the
 * refusal, or `None` when the request may proceed. The startup check
 * refuses the limit without a `RateLimiter`, so that refusal is a backstop:
 * the limit never runs as a silent no-op. With no address there is no
 * key: the request is refused rather than skipped or counted under a
 * bucket that other callers share.
 */
const consumeEndpointLimit = (
  rule: EndpointRateLimitRule,
  failOpen: boolean,
  ipv6PrefixLength: number,
): Effect.Effect<Option.Option<HttpServerResponse.HttpServerResponse>> =>
  Effect.gen(function* () {
    const limiter = yield* Effect.serviceOption(RateLimiter);
    if (Option.isNone(limiter)) return Option.some(yield* noRateLimiterResponse());
    const clientIp = yield* Effect.serviceOption(ClientIP);
    const ip = Option.flatMap(clientIp, (resolved) => resolved.ip);
    if (Option.isNone(ip)) {
      return Option.some(
        HttpServerResponse.jsonUnsafe({ message: NO_CLIENT_ADDRESS }, { status: 429 }),
      );
    }
    const denied = yield* limiter.value
      .consumeToken(`ip:${ruleKey(rule)}:${rateLimitAddressKey(ip.value, ipv6PrefixLength)}`, {
        maxRequests: rule.maxRequests,
        window: rule.window,
        ...(rule.blockDuration !== undefined && { blockDuration: rule.blockDuration }),
      })
      .pipe(
        Effect.as("allowed" as const),
        Effect.catchTags({
          RateLimitError: (e) => Effect.succeed(e),
          AuthError: (e) => Effect.as(limiterStoreFault(e, failOpen), "store-fault" as const),
        }),
      );
    if (denied === "allowed") return Option.none();
    if (denied === "store-fault") {
      return failOpen ? Option.none() : Option.some(limiterStoreFaultResponse());
    }
    return Option.some(tooManyRequests(denied.retryAfter));
  });

/**
 * Log a rate-limit store error: the request is refused, or under
 * `onStoreError: "fail-open"` served without its limit, never silently.
 */
const limiterStoreFault = (error: AuthError, failOpen: boolean): Effect.Effect<void> =>
  failOpen
    ? Effect.logWarning(
        "[effect-auth] rate-limit store error; serving the request unlimited (onStoreError: fail-open)",
        error,
      )
    : Effect.logError("[effect-auth] rate-limit store error; the request is refused", error);

/** The answer to a request whose limit could not be counted: a generic `500`. */
const limiterStoreFaultResponse = (): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.jsonUnsafe({ message: "Internal server error" }, { status: 500 });

/**
 * The per-endpoint IP limit, as router middleware on every auth route. It runs
 * once the router has matched the request, before the endpoint decodes the
 * request or runs any auth logic, and finds its rule by the matched endpoint's
 * path template and method, so no spelling of the path escapes it.
 */
const endpointRateLimit = (
  rules: ReadonlyArray<EndpointRateLimitRule>,
  failOpen: boolean,
  ipv6PrefixLength: number,
) =>
  HttpRouter.middleware((effect) =>
    Effect.gen(function* () {
      const { route } = yield* HttpRouter.RouteContext;
      const request = yield* HttpServerRequest.HttpServerRequest;
      const method = route.method === "*" ? request.method.toUpperCase() : route.method;
      const rule = findEndpointRule(rules, openApiTemplate(route.path), method);
      const refused = Option.isNone(rule)
        ? Option.none()
        : yield* consumeEndpointLimit(rule.value, failOpen, ipv6PrefixLength);
      return Option.isSome(refused) ? refused.value : yield* effect;
    }),
  ).layer;

/**
 * The token endpoints, by path template: RFC 6749 §5.1 / §5.2 and RFC 8628
 * §3.5, and RFC 7009 revocation, whose request carries a token too.
 */
const TOKEN_ENDPOINTS: ReadonlyArray<string> = ["/oauth2/token", "/oauth2/revoke", "/device/token"];

/**
 * A token endpoint's every answer is `no-store`, an error included (RFC 6749
 * §5.2), as router middleware: it marks the response once the router has
 * matched the endpoint and before the endpoint decodes its payload, so the
 * `400` for a malformed request carries it too, which the handlers' own
 * `noStore` never sees.
 */
const tokenEndpointsNoStore = HttpRouter.middleware((effect) =>
  Effect.gen(function* () {
    const { route } = yield* HttpRouter.RouteContext;
    if (Arr.contains(TOKEN_ENDPOINTS, openApiTemplate(route.path))) yield* noStore;
    return yield* effect;
  }),
).layer;

/** The IPv6 prefix `ipRateLimit` groups a client by: its own, else /64. */
const ipv6PrefixLength = (ipRateLimit?: HttpIPRateLimitConfig | false): number =>
  (ipRateLimit === false ? undefined : ipRateLimit?.ipv6PrefixLength) ??
  DEFAULT_IPV6_RATE_LIMIT_PREFIX;

/** The rules `ipRateLimit` puts in force: none for `false`, else its own or the defaults. */
const endpointRules = (
  ipRateLimit?: HttpIPRateLimitConfig | false,
): ReadonlyArray<EndpointRateLimitRule> =>
  ipRateLimit === false ? [] : (ipRateLimit?.rules ?? defaultEndpointRules);

// The class lives in Errors.ts; its TSDoc says when each check raises it.
export { ClientAddressConfigError } from "../Errors.ts";

// The class lives in Errors.ts with the other startup errors; `make` throws it
// under `strict`.
export { ServicesBuildPendingError } from "../Errors.ts";

// The class lives in Errors.ts with the other startup errors; `make` throws it
// and `makeAsync` rejects with it under `strict`.
export { SignUpAttributesConfigError } from "../Errors.ts";

/**
 * The startup check on `signUpAttributes`: a key of
 * `SIGN_UP_PROTECTED_ATTRIBUTES` there does nothing, since a sign-up never
 * stores one. Under `strict` the handler refuses to start
 * ({@link SignUpAttributesConfigError}); otherwise it logs a warning naming
 * the keys and starts.
 */
const checkSignUpAttributes = (
  options: AuthWebHandlerOptions<unknown>,
): Effect.Effect<void, SignUpAttributesConfigError> => {
  const named = Arr.filter(options.signUpAttributes ?? [], (key) =>
    SIGN_UP_PROTECTED_ATTRIBUTES.includes(key),
  );
  if (Arr.isReadonlyArrayEmpty(named)) return Effect.void;
  const message =
    `signUpAttributes names ${named.map((key) => `"${key}"`).join(", ")}, which a sign-up never ` +
    "stores (SIGN_UP_PROTECTED_ATTRIBUTES: the ban, SCIM and anonymous-user keys), so listing " +
    "them does nothing. Remove them from signUpAttributes.";
  return options.strict === true
    ? Effect.fail(new SignUpAttributesConfigError({ message, attributes: named }))
    : Effect.logWarning(`[effect-auth] ${message}`);
};

/**
 * How the Fetch Metadata CSRF check is applied: `"enforce"` (the default)
 * refuses what it refuses; `"report"` logs a warning for each request it
 * would refuse and applies only the `Origin` / `Referer` check, under which a
 * request with no origin signal passes, for rolling it out.
 *
 * @since 0.13.0
 * @category models
 */
export type FetchMetadataMode = "enforce" | "report";

/**
 * CSRF settings for {@link make}.
 *
 * @since 0.13.0
 * @category models
 */
export interface CsrfOptions {
  /** Default `"enforce"`. */
  readonly fetchMetadata?: FetchMetadataMode;
}

/**
 * Options for the mountable auth Web handler.
 */
export interface AuthWebHandlerOptions<E = never> {
  /**
   * Your service layer (SessionService, AuthLifecycle, stores, ...). A build
   * that fails makes `make` throw, or `makeAsync` reject, with its failure.
   */
  readonly services: Layer.Layer<AuthServices, E>;
  /** Cookie configuration. */
  readonly cookie?: CookieConfig;
  /**
   * Enable multi-session: one browser can hold several signed-in accounts and
   * switch between them. Each sign-in appends to a device session list; the
   * active session is the primary cookie. See the `/device-sessions` endpoints.
   */
  readonly multiSession?: MultiSessionConfig;
  /**
   * The keys of `attributes` a sign-up (`POST /users`) may set on the new
   * user. Default `[]`: a sign-up stores no attribute its caller sent.
   * A key not named here is dropped without an error, so existing clients
   * that send one keep signing up, and the answer does not tell a caller
   * which keys the server guards. The new user's attributes in the answer
   * show what was kept.
   *
   * List only keys that carry no authority. Whatever this names,
   * `EmailPasswordService.signUp` and `AuthLifecycleService.signUp` never
   * store the configured `UserServiceConfig.serverOnlyAttributes` (default
   * `["role"]`) or `SIGN_UP_PROTECTED_ATTRIBUTES` (the ban, SCIM and anonymous-user
   * keys) from a sign-up. The kept attributes may take at most
   * {@link SIGN_UP_ATTRIBUTES_MAX_BYTES} as JSON; a larger bag is refused
   * with `400`.
   *
   * Naming a key of `SIGN_UP_PROTECTED_ATTRIBUTES` here does nothing, so the
   * handler logs a warning naming it when it is built, and with
   * {@link strict} refuses to start ({@link SignUpAttributesConfigError}).
   */
  readonly signUpAttributes?: ReadonlyArray<string>;
  /**
   * The keys of a user's `attributes` left out of every `users` resource and
   * user view the handler answers with, except on the admin endpoints
   * (`/admin/users`, `/user-bans`), which show the whole bag. Default
   * {@link CLIENT_HIDDEN_ATTRIBUTES}: the ban and SCIM keys. Hiding a key only
   * hides it; it does not refuse writes (`UserServiceConfig.serverOnlyAttributes`
   * does that). Add server-side keys of your own with
   * `[...CLIENT_HIDDEN_ATTRIBUTES, "internalNote"]`.
   *
   * `RemoteSession` reads users through `/sessions/current` and
   * `/api-keys/current`, so an app that authorizes on a hidden key over it
   * needs that key left visible here.
   */
  readonly clientHiddenAttributes?: ReadonlyArray<string>;
  /**
   * The {@link ApiKeyAuthorityAttribute}s (`permissions`, `remaining`,
   * `rateLimit`) a signed-in user may set on their own keys through
   * `POST /api-keys` and `PATCH /api-keys/:id`. Default none: a request that
   * sets one is refused with `403`, so these are granted by the server
   * (`ApiKeyService`'s `create` / `update` options, or its config defaults)
   * and an application may treat them as authority, checking
   * `ApiKeyService.verify(key, { billing: ["write"] })` or metering on
   * `remaining`. The owner may always set the key's name, prefix, metadata,
   * `enabled` and expiry.
   *
   * Name an attribute here (or pass {@link API_KEY_AUTHORITY_ATTRIBUTES} for
   * all three) to let owners narrow their own keys. Then the attribute is the
   * owner's choice, not a grant: never treat it as authority.
   */
  readonly apiKeyClientAttributes?: ReadonlyArray<ApiKeyAuthorityAttribute>;
  /**
   * The `Clear-Site-Data` directives signing out (`DELETE /sessions/current`,
   * or `DELETE /sessions/:id` naming the caller's own session) sends. Default
   * {@link DEFAULT_SIGN_OUT_CLEAR_SITE_DATA}: `"cache"`, `"cookies"` and
   * `"storage"`. `false` sends none. Revoking another session sends none,
   * since it must not sign the caller out.
   *
   * `"cookies"` clears every cookie of the registrable domain, its other
   * subdomains' included, and `"storage"` every origin's local storage there:
   * narrow the list (`["cache"]`) when other apps share the domain or the app
   * keeps data across accounts. With `multiSession` on, `"cookies"` is
   * never sent, so the device's other accounts stay signed in.
   */
  readonly signOutClearSiteData?: ReadonlyArray<ClearSiteDataDirective> | false;
  /**
   * Bind sessions to a key the client holds (RFC 9449 DPoP). Off by default.
   * On, it needs an `OidcJwtReplayStore` in `services` to spend each proof's
   * `jti` (without one `make` throws `SessionConfigError`). A sign-in or
   * device-token request carrying a `DPoP` proof then gets a session bound to
   * the proof's key (`Types.DPOP_JKT_ATTRIBUTE`; the device grant answers
   * `token_type: "DPoP"`), and the token works only as
   * `Authorization: DPoP <token>` with a fresh proof by that key on every
   * request (never from the session cookie or the cookie cache). A request
   * without a proof gets a bearer session as before.
   *
   * A proof's `htu` names the URL the client called. `origin` replaces the
   * origin of the URL the handler sees, for a deployment behind a proxy that
   * rewrites it.
   */
  readonly sessionDpop?: boolean | { readonly origin?: string };
  /**
   * Bind browser sessions to a key in the device's secure hardware (W3C
   * Device Bound Session Credentials). Off by default. On, it needs a
   * `RootSecret`, an `OidcJwtReplayStore` and the `SessionStore` in
   * `services` (without them `make` throws `SessionConfigError`). Every
   * session-issuing response then carries `Secure-Session-Registration`; a
   * browser that supports it registers at `POST /device-bound-sessions`,
   * proving its key, and from then on the session validates only beside the
   * short-lived bound cookie (`<session cookie>_dbsc`) the browser refreshes
   * at `POST /device-bound-sessions/refresh` with a proof by that key. A
   * stolen session cookie works for at most `boundCookieMaxAge` (default
   * `"10 minutes"`). A browser without support keeps an unbound session as
   * before, unless `required` is set: then a session presented through the
   * session cookie is refused once it is `registrationWindow` old (default
   * `"1 minute"`) and still unbound. Both are whole seconds; a number is
   * milliseconds. A bearer presentation is never held to
   * it.
   */
  readonly deviceBoundSessions?:
    | boolean
    | {
        readonly boundCookieMaxAge?: Duration.Input;
        readonly required?: boolean;
        readonly registrationWindow?: Duration.Input;
      };
  /**
   * Where the SAML assertion consumer service (`POST /sso/saml/acs/:providerId`)
   * redirects the browser after a sign-in (default `"/"`) or a refused
   * response (default the same, with an `error` query parameter).
   */
  readonly sso?: SsoRedirectConfig;
  /**
   * Mount path prefix to strip before routing, e.g. `"/api/auth"`. When set, a
   * request to `/api/auth/sessions` is routed to the `/sessions` endpoint.
   */
  readonly prefix?: string;
  /**
   * Origins (e.g. `"https://app.example.com"`) allowed to make state-changing
   * requests, in addition to the request's own origin.
   *
   * **CSRF protection**: every request but a read (`GET`, `HEAD`,
   * `OPTIONS`) is checked before it is decoded, and a refusal is `403`. A
   * browser's `Sec-Fetch-Site` decides first: `same-origin` passes;
   * `same-site` and `cross-site` pass only when `Origin` is the request's own
   * origin or in this list; `none` (a navigation the user started) and any
   * other value are refused. Without it (an older browser, a non-browser
   * caller), `Origin` must be the request's own or listed, and failing that
   * the `Referer`'s origin (a plain HTML form submission). A request with none
   * of the three passes only when it carries no session cookie (curl, a
   * bearer or API-key caller); one that forwards a browser's session cookie
   * must forward its `Origin` or `Sec-Fetch-Site` too. {@link csrf} rolls the
   * Fetch Metadata part out in report-only mode.
   *
   * Four protocol endpoints skip the check, since cross-site callers post to
   * them by design and each carries its own proof: `POST /oauth2/token`,
   * `POST /oauth2/revoke`, `POST /register` and the SAML ACS (`POST /sso/saml/acs/:providerId`),
   * which needs the pre-login cookie `POST /sso-authorizations` sets. Don't
   * list an IdP's origin here: that would trust it on every endpoint.
   *
   * **Host trust**: the request URL's origin is derived from the `Host` header
   * as seen by the application. When deployed behind a reverse proxy you MUST
   * configure {@link trustedProxy} (`ClientIP`) so the proxy
   * forwards the correct `Host` and the origin comparison is accurate.
   */
  readonly trustedOrigins?: ReadonlyArray<string>;
  /** How the CSRF check (see {@link trustedOrigins}) is applied. */
  readonly csrf?: CsrfOptions;
  /**
   * Maximum allowed request-body size in bytes. Default `65536` (64 KiB).
   * A request whose `Content-Length` exceeds it is refused with `413 Payload
   * Too Large` before its body is read; any other body is counted as it
   * streams in and refused with `413` as soon as it passes the limit, so an
   * omitted or understated `Content-Length` (a chunked body) does not bypass
   * it. The body is read into memory before it is decoded.
   */
  readonly maxBodySize?: number;
  /**
   * Serve the generated OpenAPI document and an API reference UI. When `true`,
   * `GET {prefix}/openapi.json` returns the OpenAPI 3.1 document and
   * `GET {prefix}/reference` returns a Scalar reference page. Default `false`
   * (keep off in production unless you intend to expose the docs publicly).
   */
  readonly docs?: boolean;
  /**
   * Trusted-proxy configuration for resolving the real client IP.
   *
   * **Secure default**: without this option, all `X-Forwarded-For` and similar
   * headers are IGNORED and the socket remote address is used as-is.
   *
   * Provide this only when the app is deployed behind a known reverse proxy.
   * The resolved IP is available to all hooks and handlers via
   * `Effect.serviceOption(ClientIP)`.
   *
   * Behind Cloudflare, pass {@link ClientIP.cloudflare} (trusts `CF-Connecting-IP`
   * alone). That is correct only when the app is reachable solely through
   * Cloudflare; the `trustedHeader` form of `TrustedProxyConfig` documents the
   * trust assumption in full.
   *
   * `Http.make` serves Web `Request`s, which never carry a socket address, so
   * with this option set the address comes only from the forwarded data. Under
   * `{ hopCount: n }` the client is the `n`-th `X-Forwarded-For` entry from the
   * right (the entry the outermost trusted proxy wrote), never one the client
   * sent ahead of it, and only an IP literal is ever taken. When
   * that data is absent or unusable, the request has no client address:
   * `ClientIP` carries `None`, and a request that reaches a rate-limited
   * endpoint (see {@link ipRateLimit}) or an `IPRateLimitPlugin` hook is refused
   * with `429`.
   */
  readonly trustedProxy?: TrustedProxyConfig;
  /**
   * Where a request's country comes from, for the context a new session
   * records (`ClientContext`) and `SessionGeoBindingPlugin`:
   * `ClientContext.cloudflareCountry` on Workers, or
   * `ClientContext.countryHeader(name)` behind a proxy that sets that header
   * on every request. Omitted, sessions record no country. The browser
   * family and the keyed network are recorded either way.
   */
  readonly clientGeo?: ClientGeo;
  /**
   * IP-keyed rate limiting at the HTTP boundary, before handlers run. **On by
   * default**: omitted or `{}`, the built-in
   * {@link defaultEndpointRules} apply; `{ rules: [...] }` replaces them with a
   * custom rule set; `false` turns the limit off, and is the only way to.
   *
   * Requires `RateLimiter` in the `services` layer (compose it with its
   * store via `RateLimiter.layer().pipe(Layer.provide(rateLimitStoreLayer))`).
   * Without one, `make` throws `RateLimiterConfigError`, so the app fails to
   * start rather than run with the limit off. When `services` finishes
   * building only after `make` returns (asynchronous work while building; see
   * `make`), the handler's build fails with that error instead, and every
   * request rejects with it; {@link makeAsync} rejects with it at startup.
   * Requests that exceed a limit receive HTTP 429 before any auth logic runs.
   *
   * **Client address required**: the limiter keys each request by its client
   * address, so `make` throws {@link ClientAddressConfigError} unless this is
   * `false` or {@link trustedProxy} is set. A Web `Request` has no socket
   * address to fall back on.
   *
   * **Overriding a default.** The first rule that matches an endpoint wins, so
   * a deployment changes one endpoint's limit by putting its own rule ahead of
   * the defaults: `{ rules: [{ path: "/oauth2/token", methods: ["POST"],
   * maxRequests: 600, window: "1 minute" }, ...defaultEndpointRules] }` lets a
   * confidential client's backend call the token endpoint from one address
   * more often, and leaves every other default in force. Leaving
   * `defaultEndpointRules` out of `rules` drops the defaults altogether.
   *
   * Each rule is matched against the endpoint the router matched, by its path
   * template and method, so no spelling of a path (case, trailing or duplicate
   * slashes, percent-encoding) escapes its limit.
   *
   * A request to a rate-limited endpoint that resolves no address is refused
   * with `429` and is not counted. It is never let through unlimited and never
   * counted under a bucket shared with other callers. Requests to endpoints
   * with no rule are unaffected.
   */
  readonly ipRateLimit?: HttpIPRateLimitConfig | false;
  /**
   * Refuse configuration that would otherwise only be warned about, and a
   * `services` build `make` cannot check at startup. Default `false`.
   *
   * With it, {@link make} throws (and {@link makeAsync} rejects with)
   * {@link SignUpAttributesConfigError} when {@link signUpAttributes} names a
   * key of `SIGN_UP_PROTECTED_ATTRIBUTES`, which without it is a logged
   * warning.
   *
   * It also makes {@link make} throw {@link ServicesBuildPendingError} when the
   * `services` build has not finished by the time `make` has run it as far as
   * it runs synchronously.
   *
   * Without it, `make` returns for such a build (asynchronous work, merged
   * layers that yield, a forked fiber the build waits on, a failed build whose
   * finalizer does asynchronous work: see `make`), and the startup checks run
   * when the build finishes: a failure then fails the handler's build, so
   * every request rejects with it. With it, the app fails to start instead,
   * and the error's message names {@link makeAsync}, which waits for such a
   * build.
   *
   * Before it throws, `make` interrupts the build and releases what the build
   * acquired, as far as that runs synchronously. Two parts finish after `make`
   * has thrown: a finalizer that does asynchronous work, and, when the build
   * is in an uninterruptible step that waits on asynchronous work (an
   * `Effect.acquireRelease` acquire that awaits), the whole release, since the
   * interrupt waits for that step to end.
   *
   * A build that is failing when `make` throws, such as a step that failed
   * while a finalizer it runs awaits, ends with that failure rather than the
   * interrupt. `make` throws `ServicesBuildPendingError` all the same, and
   * logs the build's failure with `Effect.logError` when the build ends.
   *
   * A build that finishes synchronously is unaffected: `make` throws the
   * startup errors or the build's own failure, or returns the handler, as it
   * does without this option.
   *
   * {@link makeAsync} waits for the build however it is composed, so its
   * startup errors always reject at startup; there `strict` only refuses
   * protected `signUpAttributes`.
   */
  readonly strict?: boolean;
}

/**
 * The Scalar bundle the docs page loads: an exact version with its
 * Subresource Integrity hash, so a changed file on the CDN is refused rather
 * than run as same-origin script. Bump both together; the hash is
 * `openssl dgst -sha384 -binary dist/browser/standalone.js | base64` over the
 * file in the package's npm tarball.
 */
const SCALAR_SCRIPT = {
  src: "https://cdn.jsdelivr.net/npm/@scalar/api-reference@1.78.0/dist/browser/standalone.js",
  integrity: "sha384-cnEoXciWDGHIneAhs8XGPl143JvH/wcjYOm32qUmBmneG0OUgCS7XTxrI3OLrrbX",
} as const;

/** Minimal Scalar API reference shell pointing at the sibling `openapi.json`. */
const scalarReferenceHtml = `<!doctype html>
<html>
  <head>
    <title>effect-auth API reference</title>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
  </head>
  <body>
    <script id="api-reference" data-url="openapi.json"></script>
    <script
      src="${SCALAR_SCRIPT.src}"
      integrity="${SCALAR_SCRIPT.integrity}"
      crossorigin="anonymous"
      referrerpolicy="no-referrer"
    ></script>
  </body>
</html>
`;

const openApiJsonResponse = (): Response =>
  Response.json(getOpenApiSpec(), {
    status: 200,
    headers: { "content-type": "application/json" },
  });

const referenceResponse = (): Response =>
  new Response(scalarReferenceHtml, {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8" },
  });

/**
 * The protocol endpoints a cross-site caller posts to by design, which the
 * Origin gate leaves alone (paths inside the mount `prefix`). Each carries its
 * own proof and never acts on the session cookie: the token and revocation
 * endpoints and dynamic registration authenticate the client in the request
 * itself, and the
 * SAML ACS, which the IdP's page form-POSTs from the IdP's origin, needs the
 * pre-login cookie (`SameSite=None`) and a signed response. Listing the IdP in
 * `trustedOrigins` instead would open every endpoint to it.
 *
 * Only these exact spellings are exempt: another spelling the router also
 * matches still meets the gate, which only fails closed.
 */
const isOriginExempt = (method: string, path: string): boolean =>
  method.toUpperCase() === "POST" &&
  (path === "/oauth2/token" ||
    path === "/oauth2/revoke" ||
    path === "/register" ||
    /^\/sso\/saml\/acs\/[^/]+$/.test(path));

/**
 * The CSRF gate's verdict for one request: whether to refuse it, and what
 * `"report"` mode logs (a refusal the Fetch Metadata check would have made
 * that the `Origin` / `Referer` check let through).
 */
interface CsrfVerdict {
  readonly refuse: boolean;
  readonly report: Option.Option<Csrf.CsrfRefusal>;
}

/** The CSRF gate: an exempt protocol endpoint passes, else {@link Csrf}'s checks decide. */
const csrfVerdict = (
  request: Request,
  inner: Option.Option<string>,
  context: Csrf.CsrfContext,
  mode: FetchMetadataMode,
): CsrfVerdict => {
  if (Option.isSome(inner) && isOriginExempt(request.method, inner.value)) {
    return { refuse: false, report: Option.none() };
  }
  const refusal = Csrf.fetchMetadataRefusal(request, context);
  if (mode === "enforce") return { refuse: Option.isSome(refusal), report: Option.none() };
  const refuse = Option.isSome(Csrf.legacyRefusal(request, context));
  return { refuse, report: refuse ? Option.none() : refusal };
};

/**
 * A refusal `"report"` mode let through, for the router middleware to log
 * under the application's logger.
 */
const CsrfReport: Context.Reference<Option.Option<Csrf.CsrfRefusal>> = Context.Reference<
  Option.Option<Csrf.CsrfRefusal>
>("@effect-auth/http/CsrfReport", { defaultValue: () => Option.none() });

/**
 * A mounted auth handler, as {@link make} and {@link makeAsync} return it.
 */
export interface AuthWebHandler {
  /**
   * Serve one Web `Request`. Mount it in any framework (SvelteKit, Next, Hono,
   * …).
   */
  readonly handler: (request: Request, context?: Context.Context<never>) => Promise<Response>;
  /** Release the handler's scope, including the `services` it built. */
  readonly dispose: () => Promise<void>;
}

/**
 * The startup check of `ipRateLimit`, which needs no build: a rate limit
 * keyed by client address needs an address source. A Web Request has no socket
 * address, so `trustedProxy` must be configured. Its IPv6 prefix length must
 * be one it can key on.
 */
const ipRateLimitAddressError = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<ClientAddressConfigError | RateLimiterConfigError> =>
  Option.firstSomeOf<ClientAddressConfigError | RateLimiterConfigError>([
    trustedProxyError(options),
    ipv6PrefixError(options),
    ruleDurationError(options),
    options.ipRateLimit !== false && options.trustedProxy === undefined
      ? Option.some(
          new ClientAddressConfigError({
            message:
              "ipRateLimit (on by default) needs a client address, and a Web Request has none under Http.make or Http.makeAsync. " +
              "Set trustedProxy (for example ClientIP.cloudflare) to key the limit by the visitor's address, " +
              "or set ipRateLimit: false to serve without the limit.",
          }),
        )
      : Option.none(),
  ]);

/** Whether a rule's duration is missing (when it must be set) or not finite and positive. */
const isBadRuleDuration = (optional: boolean, input?: Duration.Input): boolean =>
  input === undefined
    ? !optional
    : Option.isNone(decodeMillis(input).pipe(Option.filter((ms) => ms > 0)));

/** A rule whose `window` or `blockDuration` is not a finite, positive duration. */
const ruleDurationError = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<RateLimiterConfigError> =>
  Arr.findFirst(
    endpointRules(options.ipRateLimit),
    (rule) => isBadRuleDuration(false, rule.window) || isBadRuleDuration(true, rule.blockDuration),
  ).pipe(
    Option.map(
      (bad) =>
        new RateLimiterConfigError({
          message: `ipRateLimit rule for ${String(bad.path)} needs a finite, positive window and blockDuration.`,
        }),
    ),
  );

/** An `ipRateLimit.ipv6PrefixLength` that is not an integer from 1 to 128. */
const ipv6PrefixError = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<RateLimiterConfigError> => {
  const length = ipv6PrefixLength(options.ipRateLimit);
  return isIpv6RateLimitPrefix(length)
    ? Option.none()
    : Option.some(
        new RateLimiterConfigError({
          message: `ipRateLimit.ipv6PrefixLength must be an integer from 1 to 128, got ${String(length)}.`,
        }),
      );
};

/**
 * A `trustedProxy` that can never resolve an address: a `hopCount` that is not
 * a non-negative integer. `resolveClientIP` answers `None` for every
 * request under it, so every limited request would be refused; the handler
 * refuses to start instead.
 */
const trustedProxyError = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<ClientAddressConfigError> => {
  const hopCount = options.trustedProxy?.hopCount;
  return hopCount === undefined || (Number.isSafeInteger(hopCount) && hopCount >= 0)
    ? Option.none()
    : Option.some(
        new ClientAddressConfigError({
          message:
            `trustedProxy.hopCount must be a non-negative integer (the number of trusted proxies in front of the app), got ${String(hopCount)}. ` +
            "With it no request resolves a client address, so every rate-limited request would be refused.",
        }),
      );
};

/**
 * Why a finished `services` build cannot be served, or `None` when it can:
 * a failed build gives the failure's error, or for a defect the defect itself,
 * as `Effect.runSync` throws (`Cause.squash`); a built context gives the error
 * of {@link servicesConfigError}.
 */
const refusedBuild = (
  built: Exit.Exit<Context.Context<AuthServices>, unknown>,
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<{ readonly error: unknown }> => {
  if (Exit.isFailure(built)) return Option.some({ error: Cause.squash(built.cause) });
  return Option.map(servicesConfigError(built.value, options), (error) => ({ error }));
};

/**
 * Release the `services` that `make` or `makeAsync` refused. A finalizer that
 * fails is logged as an error rather than lost: the caller reports the reason
 * it refused the services, not the failed release.
 */
const releaseRefusedServices = (scope: Scope.Closeable): Effect.Effect<void> =>
  Scope.close(scope, Exit.void).pipe(
    Effect.catchCause((cause) =>
      Effect.logError(
        "[effect-auth] releasing the services Http.make or Http.makeAsync refused failed; the services build was refused for another reason",
        cause,
      ),
    ),
  );

/**
 * What `make` throws under `strict` when the `services` build has no exit
 * after it ran synchronously.
 */
const pendingBuildError = (): ServicesBuildPendingError =>
  new ServicesBuildPendingError({
    message:
      "strict is set, and the services build did not finish while Http.make ran it synchronously: " +
      "it waits on asynchronous work (a database connection, Effect.promise), on a merged layer that yields, " +
      "on a forked fiber, or, when the build fails, on a finalizer that does asynchronous work. " +
      "Use Http.makeAsync, which waits for the build, or make the build synchronous. " +
      "If the build fails, its failure is logged with Effect.logError when the build ends.",
  });

/**
 * Wait for the `services` build `make` refused under `strict`, and log its
 * failure unless it ended only by the interrupt `make` sent. The thrown
 * `ServicesBuildPendingError` cannot carry a failure the build ends with only
 * after `make` throws, such as a step that failed while a finalizer it runs
 * awaits.
 */
const logPendingBuildFailure = (fiber: Fiber.Fiber<unknown, unknown>): Effect.Effect<void> =>
  Fiber.await(fiber).pipe(
    Effect.flatMap((exit) =>
      Exit.isFailure(exit) && !Cause.hasInterruptsOnly(exit.cause)
        ? Effect.logError(
            "[effect-auth] the services build Http.make refused with ServicesBuildPendingError (strict) failed",
            exit.cause,
          )
        : Effect.void,
    ),
  );

/**
 * The handler over `services`, built once: `make` and `makeAsync` pass the
 * build they ran. `release` runs on `dispose`, after the handler's own scope
 * closes, and releases that build.
 */
const serve = <E>(
  options: AuthWebHandlerOptions<E>,
  services: Layer.Layer<
    AuthServices,
    E | ClientAddressConfigError | RateLimiterConfigError | SessionConfigError
  >,
  release: Effect.Effect<void>,
): AuthWebHandler => {
  // The IP limit is router middleware on every auth route, so it sees the
  // endpoint the router matched rather than the raw path. The later
  // `Layer.provide` is the outer middleware: `tokenEndpointsNoStore` must stay
  // after `endpointRateLimit`, so a token endpoint's 429 is `no-store` too
  // (RFC 6749 §5.2; HttpServer.test.ts, "marks a rate-limited … 429 no-store").
  const apiLayer = HttpApiBuilder.layer(AuthApi).pipe(
    Layer.provide(
      endpointRateLimit(
        endpointRules(options.ipRateLimit),
        options.ipRateLimit !== false && options.ipRateLimit?.onStoreError === "fail-open",
        ipv6PrefixLength(options.ipRateLimit),
      ),
    ),
    Layer.provide(tokenEndpointsNoStore),
    Layer.provide(
      groupLayers(options.cookie, options.multiSession, options.signUpAttributes, options.sso),
    ),
    Layer.provide(PlatformLayer),
  );
  // The handlers' service requirements are tracked as phantom
  // `Request<"Requires", RIn>` types; providing `services` to the layer's OUTPUT
  // (provideMerge) both satisfies them at runtime and zeroes the web handler's
  // leftover context (HR), yielding a plain `(request) => Promise<Response>`.
  const appLayer = apiLayer.pipe(Layer.provideMerge(services));

  const clientHiddenAttributes = options.clientHiddenAttributes ?? CLIENT_HIDDEN_ATTRIBUTES;
  const apiKeyClientAttributes = options.apiKeyClientAttributes ?? [];
  const signOutClearSiteData =
    options.signOutClearSiteData === false
      ? []
      : (options.signOutClearSiteData ?? DEFAULT_SIGN_OUT_CLEAR_SITE_DATA);
  const sessionDpop = options.sessionDpop !== undefined && options.sessionDpop !== false;
  const dpopOriginOption = P.isObject(options.sessionDpop)
    ? Option.fromUndefinedOr(options.sessionDpop.origin)
    : Option.none<string>();
  if (Option.exists(dpopOriginOption, (origin) => !URL.canParse(origin))) {
    throw new SessionConfigError({ message: "sessionDpop.origin must be an absolute URL" });
  }
  const dpopOrigin = Option.map(dpopOriginOption, (origin) => new URL(origin).origin);
  const deviceBound = deviceBoundSettings(options);
  const boundCookie = boundCookieName(resolveCookieConfig(options.cookie, options.multiSession));
  const web = HttpRouter.toWebHandler(appLayer, {
    middleware: (effect) =>
      Effect.gen(function* () {
        const req = yield* HttpServerRequest.HttpServerRequest;
        const csrfReport = yield* CsrfReport;
        if (Option.isSome(csrfReport)) {
          yield* Effect.logWarning(
            "[effect-auth] CSRF check (report mode) would refuse this request",
          ).pipe(Effect.annotateLogs({ reason: csrfReport.value, method: req.method }));
        }
        const ip = resolveClientIP(req, options.trustedProxy);
        // The default Hooks' per-account buckets go to the RateLimiter's store
        // when there is one, so every process shares them.
        const limiter = yield* Effect.serviceOption(RateLimiter);
        const bucketStore = yield* AuthenticationBucketStore;
        const clientRequest: ClientRequest = definedKeys({
          userAgent: req.headers["user-agent"],
          address: Option.getOrUndefined(ip),
          country: Option.getOrUndefined(options.clientGeo?.(req) ?? Option.none<string>()),
        });
        // A DPoP proof is checked and spent once per request; its key binds a
        // session issued now and is what a bound session is checked against.
        const dpopKey = sessionDpop
          ? yield* presentedDpopKey(req)
          : Result.succeed(Option.none<SessionBinding.PresentedKey>());
        if (Result.isFailure(dpopKey)) return dpopKey.failure;
        // Provide the resolved ClientIP to all downstream effects (the IP
        // limit, hooks, handlers).
        // A bound cookie that verifies names the session it was issued for.
        const boundSession = Option.isSome(deviceBound)
          ? yield* presentedBoundCookie(req.cookies[boundCookie])
          : Option.none<string>();
        return yield* effect.pipe(
          Effect.provideService(SessionBinding.PresentedDpopKey, dpopKey.success),
          Effect.provideService(DeviceBoundSession.PresentedBoundCookie, boundSession),
          // Required binding holds a session presented through the cookie.
          Effect.provideService(
            DeviceBoundSession.RequiredBinding,
            req.headers["authorization"] === undefined
              ? Option.flatMap(deviceBound, (settings) => settings.required)
              : Option.none(),
          ),
          Effect.provideService(DeviceBoundSessions, deviceBound),
          Effect.provideService(ClientIP, { ip }),
          Effect.provideService(CurrentClientRequest, clientRequest),
          Effect.provideService(
            AuthenticationBucketStore,
            Option.orElse(
              Option.map(limiter, (rateLimiter) => rateLimiter.takeToken),
              () => bucketStore,
            ),
          ),
          Effect.provideService(ClientHiddenAttributes, clientHiddenAttributes),
          Effect.provideService(ApiKeyClientAttributes, apiKeyClientAttributes),
          Effect.provideService(SignOutClearSiteData, signOutClearSiteData),
        );
      }),
  });

  const csrfContext: Csrf.CsrfContext = {
    trustedOrigins: options.trustedOrigins ?? [],
    sessionCookieNames: sessionCookieNames(
      resolveCookieConfig(options.cookie, options.multiSession),
    ),
  };
  const fetchMetadataMode = options.csrf?.fetchMetadata ?? "enforce";
  const prefix = options.prefix ?? "";
  const docs = options.docs ?? false;
  const maxBodySize = options.maxBodySize ?? 65536; // 64 KiB default

  /** Path relative to the mount `prefix`, or `None` when outside the prefix. */
  const innerPath = (pathname: string): Option.Option<string> => {
    if (prefix === "") return Option.some(pathname);
    if (pathname === prefix) return Option.some("/");
    if (pathname.startsWith(`${prefix}/`)) return Option.some(pathname.slice(prefix.length));
    return Option.none();
  };

  const handler = (request: Request, context?: Context.Context<never>): Promise<Response> => {
    const url = new URL(request.url);
    const withPublicUrl = Context.add(
      context ?? Context.empty(),
      PublicRequestUrl,
      Option.some(`${Option.getOrElse(dpopOrigin, () => url.origin)}${url.pathname}`),
    );
    const inner = innerPath(url.pathname);

    // When a non-empty prefix is configured, reject requests that fall outside
    // it with 404 instead of forwarding them to the router where unprefixed
    // paths might accidentally match.
    if (prefix !== "" && Option.isNone(inner)) {
      return Promise.resolve(Response.json({ message: "Not Found" }, { status: 404 }));
    }

    const csrf = csrfVerdict(request, inner, csrfContext, fetchMetadataMode);
    if (csrf.refuse) {
      return Promise.resolve(Response.json({ message: "Origin not allowed" }, { status: 403 }));
    }
    const requestContext = Option.isSome(csrf.report)
      ? Context.add(withPublicUrl, CsrfReport, csrf.report)
      : withPublicUrl;

    // A declared length over the limit is refused before anything is read;
    // `readBodyWithin` below counts the bytes that actually arrive.
    const contentLength = request.headers.get("content-length");
    if (contentLength !== null) {
      const bytes = parseInt(contentLength, 10);
      if (!isNaN(bytes) && bytes > maxBodySize) {
        return Promise.resolve(Response.json({ message: "Payload too large" }, { status: 413 }));
      }
    }

    if (docs && Option.isSome(inner) && request.method === "GET") {
      if (inner.value === "/openapi.json") return Promise.resolve(openApiJsonResponse());
      if (inner.value === "/reference") return Promise.resolve(referenceResponse());
    }

    return Effect.runPromise(Effect.result(readBodyWithin(request, maxBodySize))).then((read) => {
      if (Result.isFailure(read)) {
        return read.failure === "too-large"
          ? Response.json({ message: "Payload too large" }, { status: 413 })
          : Response.json({ message: "Bad Request" }, { status: 400 });
      }
      // Whatever wrote it, a response carrying Set-Cookie leaves `no-store`;
      // the cookie writers above mark theirs, and this holds the rule
      // for the whole handler.
      if (Option.isSome(inner) && prefix !== "") {
        url.pathname = inner.value || "/";
        return web
          .handler(new Request(url, read.success), requestContext)
          .then(noStoreWithSetCookie);
      }
      return web.handler(read.success, requestContext).then(noStoreWithSetCookie);
    });
  };
  const dispose = (): Promise<void> => web.dispose().then(() => Effect.runPromise(release));
  return { handler, dispose };
};

/** Why {@link readBodyWithin} refused a body: `413` or `400`. */
type BodyRefusal = "too-large" | "unreadable";

/**
 * The request with its body read into memory, counting the bytes as they
 * arrive: refused `"too-large"` as soon as they pass `maxBytes` (the stream
 * is cancelled, the rest never read), `"unreadable"` when the stream fails.
 */
const readBodyWithin = (
  request: Request,
  maxBytes: number,
): Effect.Effect<Request, BodyRefusal> => {
  const body = request.body;
  if (body === null) return Effect.succeed(request);
  let received = 0;
  return Stream.fromReadableStream({
    evaluate: () => body,
    onError: (): BodyRefusal => "unreadable",
  }).pipe(
    Stream.mapEffect((chunk) => {
      received += chunk.byteLength;
      return received > maxBytes ? Effect.fail<BodyRefusal>("too-large") : Effect.succeed(chunk);
    }),
    Stream.runCollect,
    Effect.map((chunks) => {
      const bytes = new Uint8Array(received);
      Arr.reduce(chunks, 0, (offset, chunk) => {
        bytes.set(chunk, offset);
        return offset + chunk.byteLength;
      });
      return new Request(request, { method: request.method, body: bytes });
    }),
  );
};

/**
 * Check the `services` build `make` runs synchronously, and throw why it is
 * refused, after releasing what it acquired. Returns when the build passed the
 * check, or is still running without `strict`.
 */
const refuseUnservableBuild = <E>(
  build: SynchronousRun<Context.Context<AuthServices>, E>,
  servicesScope: Scope.Closeable,
  options: AuthWebHandlerOptions<E>,
): void => {
  const servicesFiber = build.fiber;
  let pending = false;
  const refused = Result.getOrElse(
    Result.try((): Option.Option<{ readonly error: unknown }> => {
      build.run();
      const built = servicesFiber.pollUnsafe();
      if (built !== undefined) return refusedBuild(built, options);
      if (options.strict !== true) return Option.none();
      pending = true;
      return Option.some({ error: pendingBuildError() });
    }),
    // A task of the build, or the check itself, threw: refuse the services
    // all the same, and release what the build acquired.
    (thrown) => Option.some({ error: thrown }),
  );
  if (Option.isNone(refused)) return;
  // Stop the build if it is still running (a no-op once it has an exit),
  // then release what it acquired, as far as that runs synchronously. The
  // interrupted build unwinds on its own fiber, whose tasks (a yield while
  // it unwinds) wait in the build's dispatcher, so run both until the
  // close has an exit or neither has a task left. What waits on
  // asynchronous work (an uninterruptible acquire the interrupt waits for,
  // an asynchronous finalizer) finishes after make throws.
  const close = runSynchronously(
    Fiber.interrupt(servicesFiber).pipe(Effect.andThen(releaseRefusedServices(servicesScope))),
  );
  // One round runs the close's tasks, then the build's; `unfold` repeats it
  // while a round ran anything, without growing the stack.
  const round = (): boolean => {
    const closeRan = close.run();
    return build.run() || closeRan;
  };
  const drained = Result.try(() =>
    Arr.unfold(true, (progressed) =>
      progressed && close.fiber.pollUnsafe() === undefined
        ? Option.some([undefined, round()] as const)
        : Option.none(),
    ),
  );
  close.release();
  if (Result.isFailure(drained)) throw drained.failure;
  // A build still running here may yet fail on its own account (a failed
  // step whose finalizer is asynchronous): log that failure, which the
  // thrown ServicesBuildPendingError cannot carry.
  if (pending) Effect.runFork(logPendingBuildFailure(servicesFiber));
  throw refused.value.error;
};

/**
 * The 429 the IP rate limit answers with. `Retry-After` (and the body's
 * `retryAfter`) are whole seconds, rounded up so a client that waits that
 * long is not refused again.
 */
const tooManyRequests = (retryAfter?: Duration.Duration): HttpServerResponse.HttpServerResponse => {
  if (retryAfter === undefined) {
    return HttpServerResponse.jsonUnsafe({ message: "Too many requests" }, { status: 429 });
  }
  const seconds = Math.ceil(Duration.toSeconds(retryAfter));
  return HttpServerResponse.jsonUnsafe(
    { message: "Too many requests", retryAfter: seconds },
    { status: 429, headers: { "retry-after": String(seconds) } },
  );
};

/**
 * `Http.make`'s `deviceBoundSessions`, as its handlers read it: the path the
 * browser registers at (the mount prefix included) and the bound cookie's
 * lifetime in seconds. `None` when it is off.
 */
interface DeviceBoundSessionsSettings {
  readonly path: string;
  readonly boundCookieMaxAge: number;
  /** Under `required`, the registration window in milliseconds. */
  readonly required: Option.Option<number>;
}

const DeviceBoundSessions: Context.Reference<Option.Option<DeviceBoundSessionsSettings>> =
  Context.Reference<Option.Option<DeviceBoundSessionsSettings>>(
    "@effect-auth/http/DeviceBoundSessions",
    { defaultValue: () => Option.none() },
  );

/** The bound cookie a device-bound session needs beside the session cookie. */
const boundCookieName = (cfg: ResolvedCookieConfig): string => `${cfg.name}_dbsc`;

/**
 * The bound cookie's attributes, as the instructions name them to the browser
 * and as it is set.
 */
const boundCookieAttributes = (cfg: ResolvedCookieConfig): string =>
  `Path=${cfg.path}; HttpOnly; SameSite=Lax${cfg.secure ? "; Secure" : ""}`;

/**
 * Add `Secure-Session-Registration` to a response that issued `sessionId`,
 * when device-bound sessions are on.
 */
const offerDeviceBinding = (
  response: HttpServerResponse.HttpServerResponse,
  sessionId: string,
): Effect.Effect<HttpServerResponse.HttpServerResponse> =>
  Effect.gen(function* () {
    const settings = yield* DeviceBoundSessions;
    const rootSecret = yield* Effect.serviceOption(RootSecret);
    if (Option.isNone(settings) || Option.isNone(rootSecret)) return response;
    const challenge = yield* DeviceBoundSession.challenge(
      sessionId,
      yield* Clock.currentTimeMillis,
    ).pipe(Effect.provideService(RootSecret, rootSecret.value), PlatformCrypto.provide);
    return HttpServerResponse.setHeader(
      response,
      "secure-session-registration",
      DeviceBoundSession.registrationHeader(settings.value.path, challenge),
    );
  });

/**
 * The session `token` names when it validates, `None` on a refusal; a store
 * fault stays an `AuthError` (a `500`, never a refusal).
 */
const validatedOrNone = (token: string) =>
  Effect.gen(function* () {
    const sessions = yield* SessionService;
    return yield* sessions.validateSession(token).pipe(
      Effect.asSome,
      Effect.catch((error) =>
        P.isTagged(error, "AuthError") ? Effect.fail(error) : Effect.succeedNone,
      ),
    );
  });

/** A refusal the browser reads by its status (a `4xx` but `403` ends the binding). */
const deviceBindingRefusal = (status: number, message: string) =>
  HttpServerResponse.jsonUnsafe({ message }, { status });

/** What the two device-bound session endpoints need, or `404` when the option is off. */
const resolveDeviceBoundSessions = Effect.fn("resolveDeviceBoundSessions")(function* () {
  const settings = yield* DeviceBoundSessions;
  const rootSecret = yield* Effect.serviceOption(RootSecret);
  const replayStore = yield* Effect.serviceOption(OidcJwtReplayStore);
  const store = yield* Effect.serviceOption(SessionStore);
  if (
    Option.isNone(settings) ||
    Option.isNone(rootSecret) ||
    Option.isNone(replayStore) ||
    Option.isNone(store)
  ) {
    return yield* new S.NotFound({ message: "Device-bound sessions are not enabled" });
  }
  return {
    settings: settings.value,
    rootSecret: rootSecret.value,
    replayStore: replayStore.value,
    store: store.value,
  };
});

type DeviceBoundSessionsDeps = Effect.Success<ReturnType<typeof resolveDeviceBoundSessions>>;

/**
 * Check a `Secure-Session-Response` proof for `sessionId` and spend its
 * challenge, so a captured proof never earns a second cookie.
 */
const spendDeviceProof = (
  deps: DeviceBoundSessionsDeps,
  proof: string,
  sessionId: string,
  storedKey: Option.Option<Types.JsonObject>,
): Effect.Effect<Option.Option<DeviceBoundSession.VerifiedProof>, Errors.AuthError> =>
  Effect.gen(function* () {
    const verified = yield* DeviceBoundSession.verifyProof(DeviceBoundSession.unquote(proof), {
      sessionId,
      storedKey,
      now: yield* Clock.currentTimeMillis,
    }).pipe(
      Effect.provideService(RootSecret, deps.rootSecret),
      PlatformCrypto.provide,
      Effect.tapError((error) =>
        Effect.logInfo("[effect-auth] device-bound session proof refused", error.message),
      ),
      Effect.option,
    );
    if (Option.isNone(verified)) return verified;
    const fresh = yield* deps.replayStore.claim({
      key: yield* hashToken(`dbsc:${sessionId}:${verified.value.jti}`).pipe(PlatformCrypto.provide),
      expiresAt: DateTime.makeUnsafe(verified.value.expiresAt),
    });
    return fresh ? verified : Option.none();
  });

/**
 * The `200` that hands the browser a bound cookie for `sessionId` and the
 * session instructions (its identifier, refresh URL, scope and credential).
 */
const deviceBindingAnswer = (
  deps: DeviceBoundSessionsDeps,
  cfg: ResolvedCookieConfig,
  sessionId: string,
): Effect.Effect<HttpServerResponse.HttpServerResponse> =>
  Effect.gen(function* () {
    const maxAge = deps.settings.boundCookieMaxAge;
    const value = yield* DeviceBoundSession.boundCookieValue(
      sessionId,
      (yield* Clock.currentTimeMillis) + maxAge * 1000,
    ).pipe(Effect.provideService(RootSecret, deps.rootSecret), PlatformCrypto.provide);
    const instructions = HttpServerResponse.jsonUnsafe({
      session_identifier: sessionId,
      refresh_url: `${deps.settings.path}/refresh`,
      continue: true,
      scope: { include_site: false },
      credentials: [
        { type: "cookie", name: boundCookieName(cfg), attributes: boundCookieAttributes(cfg) },
      ],
    });
    return withNoStore(
      yield* HttpServerResponse.setCookie(instructions, boundCookieName(cfg), value, {
        httpOnly: true,
        sameSite: "lax",
        secure: cfg.secure,
        path: cfg.path,
        maxAge,
      }).pipe(Effect.orDie),
    );
  });

/**
 * `POST /device-bound-sessions`: bind the session the session cookie names
 * to the key the browser proved over a challenge for it, once. The session
 * must validate (a bound one needs its bound cookie, and is refused anyway).
 */
const registerDeviceBoundSession = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Effect.gen(function* () {
    const deps = yield* resolveDeviceBoundSessions();
    yield* noStore;
    const token = request.cookies[cfg.name];
    const proof = request.headers["secure-session-response"];
    if (token === undefined) return deviceBindingRefusal(401, "No session to bind");
    if (proof === undefined) return deviceBindingRefusal(400, "No Secure-Session-Response");
    const validated = yield* validatedOrNone(token);
    if (Option.isNone(validated)) return deviceBindingRefusal(401, "No session to bind");
    const session = validated.value.session;
    if (Option.isSome(DeviceBoundSession.boundKey(session))) {
      return deviceBindingRefusal(400, "This session is already bound");
    }
    const verified = yield* spendDeviceProof(deps, proof, session.id, Option.none());
    if (Option.isNone(verified)) return deviceBindingRefusal(400, "The proof was refused");
    const stored = yield* deps.store.get(session.id);
    if (Option.isNone(stored)) return deviceBindingRefusal(401, "No session to bind");
    yield* deps.store.update({
      ...stored.value,
      attributes: {
        ...stored.value.attributes,
        [Types.DEVICE_BOUND_KEY_ATTRIBUTE]: verified.value.key,
      },
    });
    return yield* deviceBindingAnswer(deps, cfg, session.id);
  }).pipe(
    Effect.catchTag("AuthError", (error) =>
      Effect.logError("[effect-auth] device-bound session registration failed", error).pipe(
        Effect.as(deviceBindingRefusal(500, "Internal server error")),
      ),
    ),
  );

/**
 * `POST /device-bound-sessions/refresh`: a `403` challenge for the session the
 * `Sec-Secure-Session-Id` header and the session cookie both name, then, with
 * a proof by its bound key over that challenge, a fresh bound cookie. Any
 * other refusal is a `401`, which ends the browser's binding.
 */
const refreshDeviceBoundSession = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
) =>
  Effect.gen(function* () {
    const deps = yield* resolveDeviceBoundSessions();
    yield* noStore;
    const named = request.headers["sec-secure-session-id"];
    const token = request.cookies[cfg.name];
    if (named === undefined || token === undefined) {
      return deviceBindingRefusal(401, "No device-bound session to refresh");
    }
    // The session the browser names must be the one its cookie holds, under
    // whichever digest the services stored it.
    const sessionId = DeviceBoundSession.unquote(named);
    if (!Arr.contains(yield* sessionIds(token), sessionId)) {
      return deviceBindingRefusal(401, "No device-bound session to refresh");
    }
    const stored = yield* deps.store.get(sessionId);
    const key = Option.flatMap(stored, DeviceBoundSession.boundKey);
    if (Option.isNone(key)) return deviceBindingRefusal(401, "No device-bound session to refresh");
    const proof = request.headers["secure-session-response"];
    if (proof === undefined) {
      const challenge = yield* DeviceBoundSession.challenge(
        sessionId,
        yield* Clock.currentTimeMillis,
      ).pipe(Effect.provideService(RootSecret, deps.rootSecret), PlatformCrypto.provide);
      return HttpServerResponse.jsonUnsafe(
        { message: "Prove the session's key over this challenge" },
        {
          status: 403,
          headers: {
            "secure-session-challenge": DeviceBoundSession.challengeHeader(challenge, sessionId),
          },
        },
      );
    }
    const verified = yield* spendDeviceProof(deps, proof, sessionId, key);
    if (Option.isNone(verified)) return deviceBindingRefusal(401, "The proof was refused");
    // The proof stands in for the bound cookie this once; the session must
    // still validate (expiry, standing, a DPoP key it may also be bound to).
    const validated = yield* validatedOrNone(token).pipe(
      Effect.provideService(DeviceBoundSession.PresentedBoundCookie, Option.some(sessionId)),
    );
    if (Option.isNone(validated)) {
      return deviceBindingRefusal(401, "No device-bound session to refresh");
    }
    return yield* deviceBindingAnswer(deps, cfg, sessionId);
  }).pipe(
    Effect.catchTag("AuthError", (error) =>
      Effect.logError("[effect-auth] device-bound session refresh failed", error).pipe(
        Effect.as(deviceBindingRefusal(500, "Internal server error")),
      ),
    ),
  );

/** `deviceBoundSessions` as the handlers read it; throws on a bad lifetime. */
const deviceBoundSettings = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<DeviceBoundSessionsSettings> => {
  const option = options.deviceBoundSessions;
  if (option === undefined || option === false) return Option.none();
  const settings = P.isObject(option) ? option : {};
  const wholeSeconds = (
    name: "boundCookieMaxAge" | "registrationWindow",
    fallbackSeconds: number,
  ): number => {
    const millis = decodeMillis(settings[name] ?? fallbackSeconds * 1000).pipe(
      Option.filter((ms) => ms > 0 && ms % 1000 === 0),
    );
    if (Option.isNone(millis)) {
      throw new SessionConfigError({
        message: `deviceBoundSessions.${name} must be a positive whole number of seconds`,
      });
    }
    return millis.value;
  };
  const boundCookieMaxAge =
    wholeSeconds("boundCookieMaxAge", DeviceBoundSession.DEFAULT_BOUND_COOKIE_MAX_AGE_SECONDS) /
    1000;
  const registrationWindowMs = wholeSeconds(
    "registrationWindow",
    DEFAULT_REGISTRATION_WINDOW_SECONDS,
  );
  return Option.some({
    path: `${options.prefix ?? ""}/device-bound-sessions`,
    boundCookieMaxAge,
    required: settings.required === true ? Option.some(registrationWindowMs) : Option.none(),
  });
};

/** How long an unbound browser session lives under `required` while the browser registers. */
const DEFAULT_REGISTRATION_WINDOW_SECONDS = 60;

/** The session a request's bound cookie names, when it verifies now. */
const presentedBoundCookie = (value?: string): Effect.Effect<Option.Option<string>> =>
  Effect.gen(function* () {
    const rootSecret = yield* Effect.serviceOption(RootSecret);
    if (value === undefined || Option.isNone(rootSecret)) return Option.none();
    return yield* DeviceBoundSession.verifyBoundCookie(value, yield* Clock.currentTimeMillis).pipe(
      Effect.provideService(RootSecret, rootSecret.value),
      PlatformCrypto.provide,
    );
  });

/**
 * The URL the request was made to, as `Http.make`'s handler received it
 * (before the mount prefix is stripped): what a DPoP proof's `htu` names.
 */
const PublicRequestUrl: Context.Reference<Option.Option<string>> = Context.Reference<
  Option.Option<string>
>("@effect-auth/http/PublicRequestUrl", { defaultValue: () => Option.none() });

/** `401` (presenting a token) or `400` (issuing one) for a refused DPoP proof (RFC 9449 §7.1). */
const dpopRefusal = (message: string, presenting: boolean): HttpServerResponse.HttpServerResponse =>
  HttpServerResponse.jsonUnsafe(
    { message },
    {
      status: presenting ? 401 : 400,
      headers: { "www-authenticate": 'DPoP error="invalid_dpop_proof"' },
    },
  );

/**
 * The key of the request's DPoP proof, checked and spent, or the response
 * refusing it. A request without a proof presents no key, unless it sends a
 * token under the `DPoP` scheme, which needs one. `make` refuses to start
 * without an `OidcJwtReplayStore` ({@link sessionDpopError}).
 */
const presentedDpopKey = (
  request: HttpServerRequest.HttpServerRequest,
): Effect.Effect<
  Result.Result<Option.Option<SessionBinding.PresentedKey>, HttpServerResponse.HttpServerResponse>
> =>
  Effect.gen(function* () {
    const proof = request.headers["dpop"];
    const authorization = request.headers["authorization"];
    const presented =
      authorization !== undefined && authorization.startsWith("DPoP ")
        ? Option.some(authorization.slice("DPoP ".length).trim())
        : Option.none<string>();
    const presenting = Option.isSome(presented);
    if (proof === undefined) {
      return presenting
        ? Result.fail(dpopRefusal("A DPoP-bound token needs a DPoP proof", true))
        : Result.succeed(Option.none<SessionBinding.PresentedKey>());
    }
    // One proof only (RFC 9449 §4.3); a compact JWS has no comma.
    if (proof.includes(",")) {
      return Result.fail(dpopRefusal("A request carries one DPoP proof", presenting));
    }
    const replayStore = yield* Effect.serviceOption(OidcJwtReplayStore);
    if (Option.isNone(replayStore)) {
      return Result.fail(dpopRefusal("DPoP is not enabled", presenting));
    }
    const url = Option.orElse(yield* PublicRequestUrl, () =>
      Option.map(HttpServerRequest.toURL(request), (parsed) => parsed.href),
    );
    if (Option.isNone(url)) {
      return Result.fail(dpopRefusal("The request URL is unknown", presenting));
    }
    return yield* SessionBinding.verifyDpopProof(replayStore.value, {
      proof,
      method: request.method,
      url: url.value,
      ...(Option.isSome(presented) && { accessToken: presented.value }),
    }).pipe(
      Effect.zipWith(
        Option.match(presented, {
          onNone: () => Effect.succeed<ReadonlyArray<string>>([]),
          onSome: sessionIds,
        }),
        (thumbprint, ids) => Result.succeed(Option.some({ thumbprint, sessionIds: ids })),
      ),
      Effect.catchTags({
        DpopProofError: (error) =>
          Effect.succeed(Result.fail(dpopRefusal(error.message, presenting))),
        AuthError: (error) =>
          Effect.logError("[effect-auth] spending a DPoP proof failed", error).pipe(
            Effect.as(
              Result.fail(
                HttpServerResponse.jsonUnsafe(
                  { message: "Internal server error" },
                  { status: 500 },
                ),
              ),
            ),
          ),
      }),
    );
  });

/**
 * Build a standard Web `Request => Response` handler for the auth API.
 *
 * Mount the returned `handler` in any framework (SvelteKit/Next/Hono/...).
 * `dispose` releases the handler's scope, including the `services` it built.
 *
 * `make` builds `services` once, before it returns, and the handler serves that
 * build. It throws, so the app fails to start, when the configuration cannot be
 * served as written:
 *
 * - {@link ClientAddressConfigError}: `ipRateLimit` (on unless it is
 *   `false`), an `IPRateLimitPlugin` in the `services` `Hooks`, or
 *   dynamic client registration enabled in the `services`'
 *   `OidcProviderService`, with no `trustedProxy`.
 * - `RateLimiterConfigError`: `ipRateLimit` (unless it is `false`), dynamic
 *   client registration or a `DeviceAuthorizationService` (without
 *   `allowMissingRateLimiter: true`) with no `RateLimiter` in `services`.
 * - `SessionConfigError`: `sessionDpop` with no `OidcJwtReplayStore` in
 *   `services`, or `deviceBoundSessions` without a `RootSecret`, an
 *   `OidcJwtReplayStore` and the `SessionStore` there.
 * - Any failure of the `services` build itself: the failure's error, or for a
 *   defect the defect itself, as `Effect.runSync` throws.
 * - {@link ServicesBuildPendingError}, only with `strict: true`: the build had
 *   not finished when `make` had run it synchronously (below).
 * - {@link SignUpAttributesConfigError}, only with `strict: true`:
 *   `signUpAttributes` names a key of `SIGN_UP_PROTECTED_ATTRIBUTES`. Without
 *   `strict` that is a logged warning.
 *
 * **When `make` throws, and when it cannot.** `make` is synchronous, so it can
 * throw only when the `services` build finishes before it returns. It runs the
 * build on the calling stack, the way `Effect.runSync` does: every step on the
 * build's own fiber, however many, and the start of every fiber the build
 * forks and awaits. `Layer.provideMerge` and `Layer.provide` chains build on
 * that fiber.
 * The build is still running when `make` returns if it waits on:
 *
 * - asynchronous work: a database connection, `Effect.promise`, a timer, any
 *   callback that resumes later;
 * - a forked fiber that yields before it finishes. `Layer.merge` and
 *   `Layer.mergeAll` build each layer on a fiber of its own, so a merged layer
 *   whose build yields (`Effect.yieldNow`), or runs past Effect's per-slice
 *   operation budget (2,048 operations by default), counts. So does a fiber
 *   forked with `Effect.forkScoped` that yields before it completes a
 *   `Deferred` the build awaits;
 * - a finalizer that does asynchronous work, when the build fails: Effect
 *   releases what the failed build acquired before the build ends.
 *
 * Then the same checks run when the build finishes, and fail the handler's
 * build instead of `make`: every request rejects with the error. Use
 * {@link makeAsync} when `services` may build like this. It waits for the build
 * however it is composed, and rejects with the same errors.
 *
 * **Strict.** With `strict: true`, `make` throws
 * {@link ServicesBuildPendingError} for such a build instead of returning, so
 * the app fails to start; the error's message names {@link makeAsync}. When
 * the build was failing (a step that failed while a finalizer it runs awaits),
 * `make` logs that failure with `Effect.logError` when the build ends. A build
 * that finishes synchronously is unaffected: it throws its own errors or
 * returns the handler, as without the option.
 *
 * **Release before a throw.** `make` interrupts the build if it is still
 * running, closes what the build acquired, then throws. It runs the release as
 * far as it runs synchronously, the build's own unwinding included, so two
 * parts finish after `make` has thrown: a finalizer that does asynchronous
 * work, and, when the build is in an uninterruptible step that waits on
 * asynchronous work (an `Effect.acquireRelease` acquire that awaits), the
 * whole release, since the interrupt waits for that step to end. A finalizer
 * that fails is logged with `Effect.logError` whenever it finishes, and `make`
 * throws the reason it refused the services.
 *
 * **Forked fibers.** `make` runs the build until it finishes, and no further. A
 * fiber the build forks with `Effect.forkChild` is interrupted when the layer
 * that forks it finishes building. Under `Layer.merge` or `Layer.mergeAll` that
 * is the merged layer's own build, which can end before the whole `services`
 * build does, so a fiber that has not started by then never runs. A fiber
 * forked into the layer's scope (`Effect.forkScoped`, or `Effect.forkIn` with
 * that scope) keeps running on the default scheduler after `make` returns, and
 * stops on `dispose`. A fiber forked with `Effect.forkDetach` keeps running
 * after `make` returns, and `dispose` does not stop it.
 */
export const make = <E = never>(options: AuthWebHandlerOptions<E>): AuthWebHandler => {
  const addressError = ipRateLimitAddressError(options);
  if (Option.isSome(addressError)) throw addressError.value;
  const signUpCheck = Effect.runSyncExit(checkSignUpAttributes(options));
  if (Exit.isFailure(signUpCheck)) throw Cause.squash(signUpCheck.cause);

  // Build `services` here, synchronously until the build has an exit, so the
  // startup check below sees what the handler will serve. The handler
  // reuses this build rather than building `services` again. Fibers the build
  // forks run on the default scheduler, and make does not wait for them.
  const servicesScope = Scope.makeUnsafe();
  const build = runSynchronously(Layer.buildWithScope(options.services, servicesScope));
  const servicesFiber = build.fiber;
  // Release the build's dispatcher however the check ends, then rethrow.
  const checked = Result.try(() => refuseUnservableBuild(build, servicesScope, options));
  build.release();
  if (Result.isFailure(checked)) throw checked.failure;
  // Still building, without strict (see "When make throws" above): the same
  // check runs as a layer when the build finishes, and fails the handler's
  // build instead.
  return serve(
    options,
    Layer.provideMerge(
      requireServicesConfig(options),
      Layer.effectContext(Fiber.join(servicesFiber)),
    ),
    Fiber.interrupt(servicesFiber).pipe(Effect.andThen(Scope.close(servicesScope, Exit.void))),
  );
};

/**
 * Build a standard Web `Request => Response` handler for the auth API, like
 * {@link make}, and wait for the `services` build however it is composed.
 *
 * Use it when `services` may finish building only after a synchronous call
 * returns: asynchronous work while building (a database connection,
 * `Effect.promise`), merged layers that yield, or a finalizer that does
 * asynchronous work (see {@link make}). The startup checks then still fail at
 * startup, rather than as every request rejecting.
 *
 * The promise resolves once `services` is built and checked, with the same
 * `handler` and `dispose` that `make` returns. The handler serves that build,
 * so `services` is built once, and `dispose` releases it. The promise rejects,
 * so the app fails to start, with the error `make` would throw:
 *
 * - {@link ClientAddressConfigError}: `ipRateLimit` (on unless it is
 *   `false`), an `IPRateLimitPlugin` in the `services` `Hooks`, or
 *   dynamic client registration enabled in the `services`'
 *   `OidcProviderService`, with no `trustedProxy`.
 * - `RateLimiterConfigError`: `ipRateLimit` (unless it is `false`), dynamic
 *   client registration or a `DeviceAuthorizationService` (without
 *   `allowMissingRateLimiter: true`) with no `RateLimiter` in `services`.
 * - `SessionConfigError`: `sessionDpop` with no `OidcJwtReplayStore` in
 *   `services`, or `deviceBoundSessions` without a `RootSecret`, an
 *   `OidcJwtReplayStore` and the `SessionStore` there.
 * - Any failure of the `services` build itself: the failure's error, or for a
 *   defect the defect itself, as `Effect.runPromise` rejects.
 * - {@link SignUpAttributesConfigError}, only with `strict: true`, as `make`
 *   throws it (a logged warning without `strict`).
 *
 * Before it rejects, `makeAsync` releases what the build acquired and waits
 * for every finalizer, asynchronous ones included. A finalizer that fails is
 * logged with `Effect.logError`, and the promise rejects with the reason the
 * services were refused.
 *
 * `makeAsync` waits for the build whatever `strict` says, so it never needs a
 * synchronous one; `strict` only refuses protected `signUpAttributes` here.
 *
 * A fiber the build forks with `Effect.forkChild` is interrupted when the layer
 * that forks it finishes building, and under `Layer.merge` or `Layer.mergeAll`
 * that can be before the whole `services` build finishes, so a fiber that has
 * not started by then never runs. One forked into the layer's scope
 * (`Effect.forkScoped`, or `Effect.forkIn` with that scope) keeps running after
 * the promise resolves, and stops on `dispose`. One forked with
 * `Effect.forkDetach` keeps running, and `dispose` does not stop it.
 */
export const makeAsync = <E = never>(options: AuthWebHandlerOptions<E>): Promise<AuthWebHandler> =>
  Effect.runPromise(
    Effect.gen(function* () {
      const addressError = ipRateLimitAddressError(options);
      if (Option.isSome(addressError)) return yield* addressError.value;
      yield* checkSignUpAttributes(options);
      const servicesScope = yield* Scope.make();
      const services = yield* Layer.buildWithScope(options.services, servicesScope).pipe(
        Effect.tap((built) =>
          Option.match(servicesConfigError(built, options), {
            onNone: () => Effect.void,
            onSome: Effect.fail,
          }),
        ),
        Effect.onError(() => releaseRefusedServices(servicesScope)),
      );
      return serve(options, Layer.succeedContext(services), Scope.close(servicesScope, Exit.void));
    }),
  );
