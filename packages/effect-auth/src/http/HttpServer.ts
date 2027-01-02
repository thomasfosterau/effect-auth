/**
 * The web handler for the auth HTTP contract. `make` turns the contract and
 * your service layer into a standard Web `Request => Response` handler that
 * any framework can mount. The handlers are in `groups/`, one module per
 * resource family; `RequestSession.ts` resolves a request's session and
 * `SessionResponse.ts` writes one.
 */
import * as Cause from "effect/Cause";
import * as Context from "effect/Context";
import * as SessionBinding from "../SessionBinding.ts";
import * as DeviceBoundSession from "../DeviceBoundSession.ts";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Fiber from "effect/Fiber";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Path from "effect/Path";
import * as Result from "effect/Result";
import * as Scope from "effect/Scope";
import * as Stream from "effect/Stream";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { isShallowJson } from "../JsonDepth.ts";
import { HttpApiBuilder } from "effect/http-api";
import { Etag, HttpPlatform, HttpRouter, HttpServerRequest } from "effect/http";
import { Middleware as JsonApiMiddleware } from "@thomasfosterau/effect-jsonapi";
import { AuthApi, getOpenApiSpec } from "./HttpApi.ts";
import { ClientIP, resolveClientIP, type TrustedProxyConfig } from "../ClientIP.ts";
import { RateLimiter } from "../RateLimit.ts";
import { noStore, noStoreWithSetCookie } from "./CacheControl.ts";
import * as Csrf from "./Csrf.ts";
import { AuthLifecycleService } from "../AuthLifecycle.ts";
import { AuthenticationBucketStore, Hooks } from "../Hooks.ts";
import { SessionService } from "../SessionService.ts";
import { EmailPasswordService } from "../email/EmailPassword.ts";
import { IdentifierStore } from "../Identifier.ts";
import { PasswordHasher } from "../password/Password.ts";
import { EmailVerificationService } from "../email/EmailVerification.ts";
import { PasswordResetService } from "../password/PasswordReset.ts";
import { UserService } from "../User.ts";
import { decodeMillis } from "../Lifetime.ts";
import { SessionConfigError } from "../Errors.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { type ClientGeo, type ClientRequest, CurrentClientRequest } from "../ClientContext.ts";
import {
  type HttpIPRateLimitConfig,
  openApiTemplate,
  endpointRateLimit,
  ipv6PrefixLength,
  endpointRules,
} from "./EndpointRateLimit.ts";
import {
  servicesConfigError,
  requireServicesConfig,
  type ServicesConfigError,
  warnUnreachableStores,
  runSynchronously,
  ipRateLimitAddressError,
  releaseRefusedServices,
  refuseUnservableBuild,
  checkSignUpAttributes,
} from "./ServicesBuild.ts";
import { scimGroupLayer } from "./ScimGroup.ts";
import { ssfGroupLayer } from "./SsfGroup.ts";
import { fedCmGroupLayer } from "./FedCmGroup.ts";
import { fedCmSignInsGroupLayer } from "./FedCmSignInsGroup.ts";
import {
  digitalCredentialLinksGroupLayer,
  digitalCredentialRequestsGroupLayer,
} from "./DigitalCredentialsGroup.ts";
import { authGroupLayer } from "./groups/Auth.ts";
import { sessionsGroupLayer, deviceSessionsGroupLayer } from "./groups/Sessions.ts";
import {
  identifiersGroupLayer,
  emailChangesGroupLayer,
  reauthenticationsGroupLayer,
  accountDeletionsGroupLayer,
  multiFactorEnrollmentsGroupLayer,
  backupCodeSetsGroupLayer,
} from "./groups/Account.ts";
import {
  usersGroupLayer,
  secondFactorChallengesGroupLayer,
  otpChallengesGroupLayer,
  emailVerificationsGroupLayer,
  passwordResetsGroupLayer,
  googleOneTapNoncesGroupLayer,
} from "./groups/SignUp.ts";
import {
  organizationsGroupLayer,
  organizationMembersGroupLayer,
  invitationsGroupLayer,
  organizationDomainsGroupLayer,
  organizationRolesGroupLayer,
  teamsGroupLayer,
  teamMembersGroupLayer,
} from "./groups/Organizations.ts";
import {
  adminUsersGroupLayer,
  userBansGroupLayer,
  impersonationsGroupLayer,
} from "./groups/Admin.ts";
import { apiKeysGroupLayer } from "./groups/ApiKeys.ts";
import {
  passkeyRegistrationsGroupLayer,
  passkeysGroupLayer,
  passkeySignInsGroupLayer,
} from "./groups/Passkeys.ts";
import {
  oauthClientsGroupLayer,
  tokensGroupLayer,
  deviceAuthorizationsGroupLayer,
} from "./groups/Oidc.ts";
import { ssoProvidersGroupLayer, ssoAuthorizationsGroupLayer } from "./groups/Sso.ts";
import {
  HttpCookieConfig,
  type CookieConfig,
  type MultiSessionConfig,
  boundCookieName,
  resolveCookieConfig,
  sessionCookieNames,
} from "./CookieConfig.ts";
import {
  SignUpAttributes,
  SsoRedirect,
  PublicDocumentCacheControl,
  type ApiKeyAuthorityAttribute,
  type ClearSiteDataDirective,
  type SsoRedirectConfig,
  CLIENT_HIDDEN_ATTRIBUTES,
  DEFAULT_SIGN_OUT_CLEAR_SITE_DATA,
  DeviceBoundSessions,
  ClientHiddenAttributes,
  ApiKeyClientAttributes,
  SignOutClearSiteData,
  type DeviceBoundSessionsSettings,
} from "./ServerSettings.ts";
import { presentedDpopKey, presentedBoundCookie, PublicRequestUrl } from "./RequestProof.ts";

export { internalServerError } from "./Failures.ts";

export {
  type EndpointRateLimitRule,
  type HttpIPRateLimitConfig,
  defaultEndpointRules,
} from "./EndpointRateLimit.ts";

export { ClientAddressConfigError } from "../Errors.ts";

export { ServicesBuildPendingError } from "../Errors.ts";

export { RevocationConfigError, SignUpAttributesConfigError } from "../Errors.ts";

export {
  BEARER_TOKEN_HEADER,
  type CookieConfig,
  type MultiSessionConfig,
  type ResolvedCookieConfig,
  resolveCookieConfig,
  HttpCookieConfig,
  dataCookieName,
  sessionIdFromRequest,
} from "./CookieConfig.ts";
export {
  CLIENT_HIDDEN_ATTRIBUTES,
  ClientHiddenAttributes,
  type ApiKeyAuthorityAttribute,
  API_KEY_AUTHORITY_ATTRIBUTES,
  type ClearSiteDataDirective,
  DEFAULT_SIGN_OUT_CLEAR_SITE_DATA,
  SignOutClearSiteData,
  SignUpAttributes,
  SsoRedirect,
  PublicDocumentCacheControl,
  ApiKeyClientAttributes,
  type SsoRedirectConfig,
} from "./ServerSettings.ts";
export { sessionValidationFailure, carryReissued } from "./RequestSession.ts";
export { sessionsGroupLayer, deviceSessionsGroupLayer } from "./groups/Sessions.ts";
export {
  SIGN_UP_ATTRIBUTES_MAX_BYTES,
  usersGroupLayer,
  secondFactorChallengesGroupLayer,
  otpChallengesGroupLayer,
  emailVerificationsGroupLayer,
  passwordResetsGroupLayer,
  googleOneTapNoncesGroupLayer,
} from "./groups/SignUp.ts";
export {
  identifiersGroupLayer,
  emailChangesGroupLayer,
  reauthenticationsGroupLayer,
  accountDeletionsGroupLayer,
  multiFactorEnrollmentsGroupLayer,
  backupCodeSetsGroupLayer,
} from "./groups/Account.ts";
export {
  organizationsGroupLayer,
  organizationMembersGroupLayer,
  organizationDomainsGroupLayer,
  organizationRolesGroupLayer,
  teamsGroupLayer,
  teamMembersGroupLayer,
  invitationsGroupLayer,
} from "./groups/Organizations.ts";
export {
  adminUsersGroupLayer,
  userBansGroupLayer,
  impersonationsGroupLayer,
} from "./groups/Admin.ts";
export { apiKeysGroupLayer } from "./groups/ApiKeys.ts";
export {
  passkeyRegistrationsGroupLayer,
  passkeysGroupLayer,
  passkeySignInsGroupLayer,
} from "./groups/Passkeys.ts";
export {
  oauthClientsGroupLayer,
  tokensGroupLayer,
  deviceAuthorizationsGroupLayer,
} from "./groups/Oidc.ts";
export { ssoProvidersGroupLayer, ssoAuthorizationsGroupLayer } from "./groups/Sso.ts";
export { authGroupLayer } from "./groups/Auth.ts";

/**
 * The services the auth handlers require. Your `services` layer must provide
 * all of these (a superset is fine): the core orchestration services plus the
 * `Hooks` service (provide `Hooks.Default` for no-op hooks, or a
 * `composePlugins([...])` stack). Every service here resolves its own
 * stores at Layer-construction time (`R = never`), so the type names no store
 * but `IdentifierStore`, which some handlers (e.g. `sendVerificationEmail`,
 * `listIdentifiers`) read directly.
 *
 * Keep the stores in the layer all the same, with `Layer.provideMerge` under
 * the services: a password change or reset, a ban and an account deletion
 * clear what every store holds for the user, and find a store only there or
 * where their own service was built. `make` warns of one they cannot reach,
 * and refuses it under `strict`.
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
 * The {@link AuthWebHandlerOptions} the group layers read: the cookie and
 * multi-session settings, the `signUpAttributes` keys, where the SAML
 * endpoints send the browser (`sso`) and `publicDocumentCacheControl`.
 *
 * @since 0.21.0
 * @category models
 */
export type GroupLayersOptions = Pick<
  AuthWebHandlerOptions,
  "cookie" | "multiSession" | "signUpAttributes" | "sso" | "publicDocumentCacheControl"
>;

/**
 * Every group of the {@link AuthApi} contract, with the JSON:API protocol
 * middleware its resource groups declare: what `HttpApiBuilder.layer(AuthApi)`
 * needs to build. `make` and `makeAsync` use it; compose it yourself to serve
 * the contract from your own `HttpApiBuilder` (the SCIM group is always
 * mounted and answers `404` until `ScimService` is provided).
 * The options are {@link make}'s of the same name.
 *
 * @since 0.1.0
 * @category layers
 */
export const groupLayers = (options: GroupLayersOptions = {}) =>
  Layer.mergeAll(
    authGroupLayer,
    sessionsGroupLayer,
    identifiersGroupLayer,
    usersGroupLayer,
    secondFactorChallengesGroupLayer,
    otpChallengesGroupLayer,
    emailVerificationsGroupLayer,
    passwordResetsGroupLayer,
    googleOneTapNoncesGroupLayer,
    fedCmSignInsGroupLayer,
    emailChangesGroupLayer,
    reauthenticationsGroupLayer,
    accountDeletionsGroupLayer,
    multiFactorEnrollmentsGroupLayer,
    backupCodeSetsGroupLayer,
    deviceSessionsGroupLayer,
    organizationsGroupLayer,
    organizationMembersGroupLayer,
    invitationsGroupLayer,
    organizationDomainsGroupLayer,
    organizationRolesGroupLayer,
    teamsGroupLayer,
    teamMembersGroupLayer,
    adminUsersGroupLayer,
    userBansGroupLayer,
    impersonationsGroupLayer,
    apiKeysGroupLayer,
    passkeyRegistrationsGroupLayer,
    passkeysGroupLayer,
    passkeySignInsGroupLayer,
    digitalCredentialRequestsGroupLayer,
    digitalCredentialLinksGroupLayer,
    oauthClientsGroupLayer,
    ssoProvidersGroupLayer,
    ssoAuthorizationsGroupLayer,
    tokensGroupLayer,
    deviceAuthorizationsGroupLayer,
    scimGroupLayer,
    ssfGroupLayer,
    fedCmGroupLayer,
  ).pipe(
    // The protocol middleware the JSON:API endpoints declare: content
    // negotiation, schema errors as error documents, and the create's
    // `Location` header.
    Layer.provideMerge(JsonApiMiddleware.layer),
    Layer.provide([
      HttpCookieConfig.layer(options.cookie, options.multiSession),
      Layer.succeed(SignUpAttributes, options.signUpAttributes ?? []),
      Layer.succeed(SsoRedirect, options.sso ?? {}),
      Layer.succeed(
        PublicDocumentCacheControl,
        Option.fromUndefinedOr(options.publicDocumentCacheControl),
      ),
    ]),
  );

/**
 * Runtime-agnostic platform services required by the HttpApi router. We never
 * serve files, so a no-op `FileSystem` suffices; it is both provided to
 * `HttpPlatform` and exposed in the output (the router requires `FileSystem`
 * directly too).
 */
const PlatformLayer = Layer.mergeAll(Etag.layer, Path.layer, HttpPlatform.layer).pipe(
  Layer.provideMerge(FileSystem.layerNoop({})),
);

/**
 * The token endpoints, by path template: RFC 6749 §5.1 / §5.2 and RFC 8628
 * §3.5, RFC 7009 revocation and OIDC back-channel logout, whose requests carry
 * a token too, and RFC 9126 §2.2, whose answer stands for the request.
 */
const TOKEN_ENDPOINTS: ReadonlyArray<string> = [
  "/oauth2/token",
  "/oauth2/revoke",
  "/oauth2/introspect",
  "/oauth2/par",
  "/device/token",
  "/sso/oidc/backchannel-logout/{providerId}",
];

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
    if (Array.contains(TOKEN_ENDPOINTS, openApiTemplate(route.path))) yield* noStore;
    return yield* effect;
  }),
).layer;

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
   * These protocol endpoints skip the check, since cross-site callers post to
   * them by design and each carries its own proof: `POST /oauth2/token`,
   * `POST /oauth2/revoke`, `POST /oauth2/par`, `POST /register`, the SAML ACS
   * (`POST /sso/saml/acs/:providerId`), its single logout twin
   * (`/sso/saml/slo/:providerId`) and `POST /sso/oidc/backchannel-logout/:providerId`,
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
   * it. The body is read into memory before it is decoded, and a JSON one that
   * nests more than 100 levels is refused with `400`.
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
   * warning, and {@link RevocationConfigError} when a password change or reset
   * could not reach a store that a service in `services` writes to (an
   * `ApiKeyStore` provided to `ApiKeyService` alone, say), a warning too.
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
  /**
   * `Cache-Control` for the public, non-secret documents this server serves:
   * `/jwks`, the OIDC provider's `/.well-known/jwks.json`, and the discovery
   * documents (`/.well-known/openid-configuration`,
   * `/.well-known/oauth-authorization-server`). Off by default (no
   * `Cache-Control` header): `rotate` makes the new key active at once, so a
   * JWKS cached downstream for longer than a relying party's
   * refetch-on-unknown-`kid` window would make freshly signed tokens fail
   * verification there until the cache expires. If you turn it on (for example
   * `public, max-age=300`), rotate keys at least that long before their first
   * use.
   */
  readonly publicDocumentCacheControl?: string;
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
 * itself, userinfo
 * takes an access token, the FedCM endpoints answer only the browser's own
 * requests (`Sec-Fetch-Dest: webidentity`) for an origin the client
 * registered, the authorization and end-session endpoints only
 * redirect a posted request to their own `GET`, and the
 * SAML ACS, which the IdP's page form-POSTs from the IdP's origin, needs the
 * pre-login cookie (`SameSite=None`) and a signed response. The SAML single
 * logout and OIDC back-channel logout endpoints need a message the IdP signed.
 * Listing the IdP in
 * `trustedOrigins` instead would open every endpoint to it.
 *
 * Only these exact spellings are exempt: another spelling the router also
 * matches still meets the gate, which only fails closed.
 */
const isOriginExempt = (method: string, path: string): boolean =>
  method.toUpperCase() === "POST" &&
  (path === "/oauth2/token" ||
    path === "/oauth2/revoke" ||
    path === "/oauth2/introspect" ||
    path === "/oauth2/par" ||
    path === "/oauth2/authorize" ||
    path === "/oauth2/end-session" ||
    path === "/oauth2/userinfo" ||
    path === "/fedcm/assertion" ||
    path === "/fedcm/disconnect" ||
    path === "/register" ||
    /^\/sso\/(saml\/(acs|slo)|oidc\/backchannel-logout)\/[^/]+$/.test(path));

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
 * The handler over `services`, built once: `make` and `makeAsync` pass the
 * build they ran. `release` runs on `dispose`, after the handler's own scope
 * closes, and releases that build.
 */
const serve = <E>(
  options: AuthWebHandlerOptions<E>,
  services: Layer.Layer<AuthServices, E | ServicesConfigError>,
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
    Layer.provide(groupLayers(options)),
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
  const dpopOriginOption = Predicate.isObject(options.sessionDpop)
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

/** Why {@link readBodyWithin} refused a body: `413`, or `400` for the rest. */
type BodyRefusal = "too-large" | "too-deep" | "unreadable";

/** Whether a body is JSON that nests too deeply for the schemas and stores behind the router. */
const isDeepJson = (request: Request, bytes: Uint8Array): boolean =>
  /\bjson\b/i.test(request.headers.get("content-type") ?? "") &&
  !isShallowJson(new TextDecoder().decode(bytes));

/**
 * The request with its body read into memory, counting the bytes as they
 * arrive: refused `"too-large"` as soon as they pass `maxBytes` (the stream
 * is cancelled, the rest never read), `"too-deep"` when it is JSON nested past
 * any real document, `"unreadable"` when the stream fails.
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
    Effect.flatMap((chunks) => {
      const bytes = new Uint8Array(received);
      Array.reduce(chunks, 0, (offset, chunk) => {
        bytes.set(chunk, offset);
        return offset + chunk.byteLength;
      });
      return isDeepJson(request, bytes)
        ? Effect.fail<BodyRefusal>("too-deep")
        : Effect.succeed(new Request(request, { method: request.method, body: bytes }));
    }),
  );
};

/** `deviceBoundSessions` as the handlers read it; throws on a bad lifetime. */
const deviceBoundSettings = (
  options: AuthWebHandlerOptions<unknown>,
): Option.Option<DeviceBoundSessionsSettings> => {
  const option = options.deviceBoundSessions;
  if (option === undefined || option === false) return Option.none();
  const settings = Predicate.isObject(option) ? option : {};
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
 * - {@link RevocationConfigError}, only with `strict: true`: a password change
 *   or reset cannot reach a store a service in `services` writes to. Without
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
 * **Forked fibers.** `make` runs the build's own queue until it is empty, so the
 * first slice of a fiber the build forked last may run before `make` returns. A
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
  refuseUnservableBuild(build, servicesScope, options);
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
 *   throws it (a logged warning without `strict`), and
 *   {@link RevocationConfigError} likewise.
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
            onNone: () => warnUnreachableStores(built, options),
            onSome: Effect.fail,
          }),
        ),
        Effect.onError(() => releaseRefusedServices(servicesScope)),
      );

      return serve(options, Layer.succeedContext(services), Scope.close(servicesScope, Exit.void));
    }),
  );
