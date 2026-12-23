/**
 * `HttpApiMiddleware` for any `HttpApi`: {@link layer} implements
 * `AuthMiddleware` (the session cookie or an `Authorization` bearer; `401` when
 * absent or invalid, a logged `500` on a store fault) and {@link optionalLayer}
 * implements `OptionalAuthMiddleware`. Handlers read the re-exported
 * `SessionContext` services.
 *
 * @example Attaching required auth to a group
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, FileSystem, Layer, Option, Path } from "effect"
 * import * as Schema from "effect/Schema"
 * import { Etag, HttpPlatform, HttpRouter } from "effect/http"
 * import { HttpApi, HttpApiBuilder, HttpApiEndpoint, HttpApiGroup } from "effect/http-api"
 * import { AuthMiddleware, CurrentUser, layer as authLayer } from "@thomasfosterau/effect-auth/http"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { SessionService } from "@thomasfosterau/effect-auth/SessionService"
 * import { applySessionAttributes, SessionStore } from "@thomasfosterau/effect-auth/SessionStore"
 * import { UserStore } from "@thomasfosterau/effect-auth/UserStore"
 * import { type Session, type User } from "@thomasfosterau/effect-auth/Types"
 * import * as DateTime from "effect/DateTime"
 *
 * const ProfileSchema = Schema.Struct({ id: Schema.String })
 *
 * // In-memory stores for the session service. A real app backs these with its database.
 * const sessions = new Map<string, Session>()
 * const users = new Map<string, User>()
 * const storeLayers = Layer.mergeAll(
 *   Layer.succeed(SessionStore, {
 *     create: (session) => Effect.sync(() => (sessions.set(session.id, session), session)),
 *     get: (id) => Effect.sync(() => Option.fromUndefinedOr(sessions.get(id))),
 *     update: (session) =>
 *       Effect.sync(() => (sessions.has(session.id) && sessions.set(session.id, session), session)),
 *     touch: (id, touch) =>
 *       Effect.sync(() => {
 *         const session = sessions.get(id)
 *         if (session === undefined || session.expiresAt < touch.lastActivityAt) return Option.none()
 *         const touched = { ...session, ...touch }
 *         sessions.set(id, touched)
 *         return Option.some(touched)
 *       }),
 *     setAttributes: (id, update) =>
 *       Effect.sync(() => {
 *         const written = Option.flatMap(Option.fromUndefinedOr(sessions.get(id)), (session) =>
 *           applySessionAttributes(session, update),
 *         )
 *         if (Option.isSome(written)) sessions.set(id, written.value)
 *         return written
 *       }),
 *     delete: (id) => Effect.sync(() => void sessions.delete(id)),
 *     deleteByUserId: (userId) =>
 *       Effect.sync(() => {
 *         for (const [id, session] of sessions) if (session.userId === userId) sessions.delete(id)
 *       }),
 *     listByUserId: (userId) =>
 *       Effect.sync(() => [...sessions.values()].filter((s) => s.userId === userId)),
 *   }),
 *   Layer.succeed(UserStore, { get: (id) => Effect.sync(() => Option.fromUndefinedOr(users.get(id))) }),
 * )
 *
 * // Stands in for the services the app provides (SessionService, Hooks, ...).
 * const myServiceLayer = SessionService.layer({
 *   sessionExpiresIn: { activePeriod: 7 * 86_400_000, idlePeriod: 86_400_000 },
 * }).pipe(Layer.provideMerge(Layer.mergeAll(storeLayers, Hooks.Default)))
 *
 * // 1. Define API group – mark endpoints that need auth
 * const ProfileGroup = HttpApiGroup.make("profile").add(
 *   HttpApiEndpoint.get("getProfile", "/profile", { success: ProfileSchema }).middleware(
 *     AuthMiddleware,
 *   ),
 * )
 *
 * const MyApi = HttpApi.make("MyApi").add(ProfileGroup)
 *
 * // 2. Implement the handler – CurrentUser is available in context
 * const ProfileGroupLayer = HttpApiBuilder.group(MyApi, "profile", (handlers) =>
 *   handlers.handle("getProfile", () =>
 *     Effect.gen(function* () {
 *       const user = yield* CurrentUser
 *       return { id: user.id }
 *     }),
 *   ),
 * )
 *
 * // 3. Wire up the middleware layer alongside your service layer
 * const AppLayer = HttpApiBuilder.layer(MyApi).pipe(
 *   Layer.provide(ProfileGroupLayer),
 *   Layer.provide(authLayer()),
 *   Layer.provide(myServiceLayer), // must provide SessionService, Hooks, …
 *   Layer.provide(
 *     Layer.mergeAll(
 *       Path.layer,
 *       Etag.layerWeak,
 *       HttpPlatform.layer.pipe(Layer.provide(FileSystem.layerNoop({}))),
 *       FileSystem.layerNoop({}),
 *     ),
 *   ),
 * )
 *
 * // Sign a user in and serve the app in-process.
 * const program = Effect.gen(function* () {
 *   const now = DateTime.nowUnsafe()
 *   users.set("u-1", { id: "u-1", name: "Ada", createdAt: now, updatedAt: now, attributes: {} })
 *   const sessionService = yield* SessionService
 *   // The raw token is the session id; the store keeps only its hash.
 *   return (yield* sessionService.createSession("u-1")).token
 * }).pipe(Effect.provide(myServiceLayer))
 *
 * const token = await Effect.runPromise(program)
 * const { handler, dispose } = HttpRouter.toWebHandler(AppLayer)
 * try {
 *   const signedIn = await handler(
 *     new Request("http://localhost/profile", { headers: { authorization: `Bearer ${token}` } }),
 *   )
 *   assert.equal(signedIn.status, 200)
 *   assert.deepEqual(await signedIn.json(), { id: "u-1" })
 *
 *   const anonymous = await handler(new Request("http://localhost/profile"))
 *   assert.equal(anonymous.status, 401)
 * } finally {
 *   await dispose()
 * }
 * ```
 */

import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import * as Option from "effect/Option";
import { HttpApiMiddleware, HttpApiSecurity } from "effect/http-api";
import { HttpServerRequest } from "effect/http";
import { Hooks } from "../Hooks.ts";
import { resolveNaming } from "../SessionCookies.ts";
import { SessionService } from "../SessionService.ts";
import { CurrentAuthentication, CurrentPrincipal, CurrentCredential } from "../Authorizer.ts";
import {
  CurrentSession,
  CurrentUser,
  MaybeCurrentSession,
  principalOf,
} from "../SessionContext.ts";
import * as S from "./HttpApiSchema.ts";
import type * as Types from "../Types.ts";
import { holderAuthentication, sessionCredentialClass } from "../Types.ts";
import {
  type CookieConfig,
  dataCookieName,
  type ResolvedCookieConfig,
  resolveCookieConfig,
  sessionIdFromRequest,
} from "./CookieConfig.ts";
import { internalServerError } from "./Failures.ts";
import { carryReissued, sessionValidationFailure } from "./RequestSession.ts";
import type { AuthError } from "../Errors.ts";
import { decodeSessionCacheCookie, sessionCacheGateAttributes } from "../SessionCookieCache.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { allTokenDigests } from "../TokenHash.ts";

// =============================================================================
// Context services
// =============================================================================

/**
 * The session-context services, re-exported from `SessionContext.ts`.
 *
 * They are declared there rather than here because *providing* a resolved
 * session is not an HTTP concern: the same tags are filled by the middleware
 * below, by `SessionContext.authenticatedLayer` at a non-HTTP edge, and by a
 * test harness. Re-exported so `Http.CurrentUser` keeps resolving.
 *
 * - `CurrentSession` / `CurrentUser` — provided by `AuthMiddleware`.
 * - `MaybeCurrentSession` — `Option<SessionWithUser>`, provided by **both**
 *   middlewares, and the service read-path code should depend on.
 *
 * @since 0.1.0
 * @category context
 */
export { CurrentSession, CurrentUser, MaybeCurrentSession } from "../SessionContext.ts";

// =============================================================================
// HttpApiSecurity definitions (for OpenAPI advertising)
// =============================================================================

/**
 * `HttpApiSecurity` describing the session cookie a server built from `config`
 * sets: the name `SessionCookies.resolveNaming` derives, `__Host-` prefix
 * included.
 *
 * @since 0.16.0
 * @category security
 */
export const sessionCookieSecurityFor = (config?: CookieConfig): HttpApiSecurity.ApiKey =>
  HttpApiSecurity.apiKey({ key: resolveNaming(config).name, in: "cookie" });

/**
 * `HttpApiSecurity` describing the default session cookie
 * (`__Host-conduit_session`). Use {@link sessionCookieSecurityFor} when the
 * cookie configuration differs.
 *
 * @since 0.1.0
 * @category security
 */
export const sessionCookieSecurity: HttpApiSecurity.ApiKey = sessionCookieSecurityFor();

/**
 * `HttpApiSecurity` describing the `Authorization: Bearer` scheme.
 *
 * @since 0.1.0
 * @category security
 */
export const bearerTokenSecurity: HttpApiSecurity.Http = HttpApiSecurity.bearer;

// Security scheme record attached to AuthMiddleware (drives OpenAPI output).
// Key names become OpenAPI securityScheme names.
const authSecurity = (cookie: HttpApiSecurity.ApiKey) =>
  ({ sessionCookie: cookie, bearer: bearerTokenSecurity }) as const;

// =============================================================================
// AuthMiddleware — required auth
// =============================================================================

/**
 * Required-auth `HttpApiMiddleware` tag.
 *
 * Attach to an `HttpApiGroup` or `HttpApiEndpoint` with `.middleware(AuthMiddleware)`.
 * Reads the session from the request (session cookie or
 * `Authorization: Bearer/Token` header), validates it via `SessionService`
 * (honoring the signed cookie cache), and provides `CurrentSession`,
 * `CurrentUser`, `CurrentPrincipal` (`User::"<user.id>"`) and
 * `CurrentCredential` (the class the session was issued with,
 * `sessionCredentialClass`, whichever carrier presented the token) and
 * `CurrentAuthentication` (its last proof, `holderAuthentication`) to the
 * downstream handler.
 *
 * Fails with `Unauthorized` (HTTP 401) when the session is absent, expired, or
 * invalid, and with a logged `InternalServerError` (HTTP 500) when the session
 * or user store faults.
 *
 * It also provides `MaybeCurrentSession` — always `Option.some` here, since
 * this middleware only reaches the handler when a session resolved. That is
 * what lets one effect written against the read-path service run unchanged
 * under this middleware, under `OptionalAuthMiddleware`, and under
 * `SessionContext.layer` at a non-HTTP edge.
 *
 * The tag carries `HttpApiSecurity` definitions for the cookie and Bearer
 * schemes so the derived OpenAPI spec advertises both.
 *
 * Requires `SessionService` and `Hooks` in the application's service context.
 *
 * `requires` is intentionally per-request, not resolved at Layer construction:
 * an `HttpApiMiddleware` runs once per incoming request and needs the
 * request-scoped framework services (`HttpServerRequest`,
 * `ParsedSearchParams`, `RouteContext`) plus the ambient `SessionService`/
 * `Hooks` to validate that specific request's session — there is no
 * construction-time value to resolve them to.
 *
 * @effect-expect-leaking SessionService
 * @effect-expect-leaking Hooks
 * @effect-expect-leaking HttpServerRequest
 * @effect-expect-leaking ParsedSearchParams
 * @effect-expect-leaking RouteContext
 *
 * @since 0.1.0
 * @category middleware
 */
export class AuthMiddleware extends HttpApiMiddleware.Service<
  AuthMiddleware,
  {
    requires: SessionService | Hooks;
    provides:
      | CurrentSession
      | CurrentUser
      | MaybeCurrentSession
      | CurrentPrincipal
      | CurrentCredential;
  }
>()("@effect-auth/AuthMiddleware", {
  error: [S.UnauthorizedError, S.InternalError],
  security: authSecurity(sessionCookieSecurity),
}) {}

// =============================================================================
// OptionalAuthMiddleware — optional auth
// =============================================================================

/**
 * Optional-auth `HttpApiMiddleware` tag.
 *
 * Attach to an `HttpApiGroup` or `HttpApiEndpoint` with
 * `.middleware(OptionalAuthMiddleware)`. Behaves like `AuthMiddleware` but
 * does not refuse an anonymous caller: when no valid session is found, it
 * provides `MaybeCurrentSession` with `Option.none()`. A session or user store
 * fault is a logged `500`, unless `optionalLayer`'s `onDegraded` is
 * given.
 *
 * When (and only when) a session resolves, `CurrentPrincipal`
 * (`User::"<user.id>"`) and `CurrentCredential` are provided too. Neither is
 * listed in `provides`: both are conditional, and declaring them
 * unconditionally would let a handler `yield* CurrentPrincipal` and die on
 * the anonymous path. Read them with `Effect.serviceOption(CurrentPrincipal)`
 * / `Effect.serviceOption(CurrentCredential)`, which is exactly the
 * "authorize if authenticated" shape optional-auth routes want.
 *
 * Requires `SessionService` and `Hooks` in the application's service context.
 *
 * `requires` is intentionally per-request — see {@link AuthMiddleware} for why
 * this middleware's dependencies cannot be resolved at Layer construction.
 *
 * @effect-expect-leaking SessionService
 * @effect-expect-leaking Hooks
 * @effect-expect-leaking HttpServerRequest
 * @effect-expect-leaking ParsedSearchParams
 * @effect-expect-leaking RouteContext
 *
 * @since 0.1.0
 * @category middleware
 */
export class OptionalAuthMiddleware extends HttpApiMiddleware.Service<
  OptionalAuthMiddleware,
  { requires: SessionService | Hooks; provides: MaybeCurrentSession }
>()("@effect-auth/OptionalAuthMiddleware", {
  error: S.InternalError,
}) {}

/**
 * Options for {@link optionalLayer}.
 *
 * @since 0.1.0
 * @category models
 */
export interface OptionalAuthOptions {
  /**
   * Serve the request as anonymous when the session or user store faults,
   * after reporting the fault here. Without it a fault is a logged `500`:
   * a store outage never silently turns signed-in callers into
   * anonymous ones. As with `SessionResolution.resolveFailOpen`'s
   * `onDegraded`, choosing to degrade means naming where it is reported.
   */
  readonly onDegraded?: (cause: Cause.Cause<AuthError>) => Effect.Effect<void>;
}

// =============================================================================
// Internal session resolution helper
// =============================================================================

/**
 * Resolve and validate the session from the current HTTP request.
 *
 * 1. When a signed session-data cache cookie is present and valid, the
 *    session+user are returned without a store read (cache hit).
 * 2. Otherwise, the raw session token is extracted from the
 *    `Authorization: Bearer/Token` header or the session cookie, then
 *    validated against the session store.
 *
 * Returns `Option.none()` when no token is found at all.
 * Fails with `Unauthorized` when a token is present but invalid/expired, and
 * with the store's `AuthError` when the session or user store faults:
 * each middleware decides how a fault is answered, never as a `401`.
 */
const resolveSessionFromRequest = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): Effect.Effect<
  Option.Option<Types.SessionWithUser>,
  S.Unauthorized | AuthError,
  SessionService | Hooks | HttpServerRequest.HttpServerRequest
> =>
  Effect.gen(function* () {
    // --- Cache path ---
    if (Option.isSome(cfg.cache)) {
      const cache = cfg.cache.value;
      const primary = sessionIdFromRequest(request, cfg);
      if (Option.isSome(primary)) {
        const primaryId = primary.value;
        const cached = request.cookies[dataCookieName(cfg)];
        if (cached !== undefined) {
          const gate = yield* sessionCacheGateAttributes;
          const resolved = yield* decodeSessionCacheCookie(
            cached,
            cache,
            yield* Clock.currentTimeMillis,
            yield* PlatformCrypto.provide(allTokenDigests(primaryId)),
            gate,
          ).pipe(PlatformCrypto.provide);
          if (Option.isSome(resolved)) return resolved;
        }
      }
    }

    // --- Store path ---
    const presented = sessionIdFromRequest(request, cfg);
    if (Option.isNone(presented)) return Option.none<Types.SessionWithUser>();
    const sessionId = presented.value;

    const sessionService = yield* SessionService;
    const resolved = yield* sessionService
      .validateSession(sessionId)
      .pipe(Effect.catch(sessionValidationFailure));

    return Option.some(yield* carryReissued(cfg, sessionId, resolved));
  });

/**
 * The requests whose `sessionCookie` attempt met a store fault, so the
 * `bearer` fallback answers the same `500` rather than a `401` of its own: the
 * security runtime answers with the last scheme's failure.
 */
const faultedRequests = new WeakSet<HttpServerRequest.HttpServerRequest>();

/**
 * The requests whose `sessionCookie` attempt refused a bearer token, with
 * the token and the refusal, so the `bearer` fallback answers the same token
 * with that refusal instead of validating it a second time.
 */
const refusedBearers = new WeakMap<
  HttpServerRequest.HttpServerRequest,
  { readonly token: string; readonly refusal: S.Unauthorized }
>();

/** Record `refusal` of the token `request` presented, for the `bearer` fallback. */
const recordRefusal =
  (request: HttpServerRequest.HttpServerRequest, cfg: ResolvedCookieConfig) =>
  (refusal: S.Unauthorized) =>
    Effect.sync(() =>
      Option.map(sessionIdFromRequest(request, cfg), (token) =>
        refusedBearers.set(request, { token, refusal }),
      ),
    );

/** The required-auth answer to a store fault: a logged `500`, never a `401`. */
const requiredAuthFault = (request: HttpServerRequest.HttpServerRequest) => (error: AuthError) =>
  Effect.sync(() => faultedRequests.add(request)).pipe(Effect.andThen(internalServerError(error)));

// =============================================================================
// Layer factories
// =============================================================================

/** The arguments the security runtime passes to `AuthMiddleware`'s handler for one scheme. */
type SchemeHandlerArgs<Scheme extends keyof AuthMiddleware["Service"]> = Parameters<
  AuthMiddleware["Service"][Scheme]
>;

/**
 * Build the `Layer` that implements `AuthMiddleware`.
 *
 * Reads the session from the request (session cookie or
 * `Authorization: Bearer/Token` header), validates it via `SessionService`
 * (honoring the signed cookie cache), and provides `CurrentSession` and
 * `CurrentUser` to downstream handlers.
 *
 * Fails with `Unauthorized` (HTTP 401) when the session is absent, expired, or
 * invalid, and with a logged `InternalServerError` (HTTP 500) when the session
 * or user store faults.
 *
 * @param config - Optional cookie configuration (name, secure, cache, …).
 *   Defaults match `HttpServer.make` defaults (`name: "conduit_session"`,
 *   `secure: true`). The OpenAPI document advertises the default cookie; an
 *   application with another cookie configuration uses
 *   {@link makeAuthMiddleware} instead, so the two agree.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, FileSystem, Layer, Option, Path } from "effect"
 * import * as Schema from "effect/Schema"
 * import { Etag, HttpPlatform, HttpRouter } from "effect/http"
 * import { HttpApi, HttpApiBuilder, HttpApiEndpoint, HttpApiGroup } from "effect/http-api"
 * import { AuthMiddleware, CurrentUser, layer } from "@thomasfosterau/effect-auth/http"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { SessionService } from "@thomasfosterau/effect-auth/SessionService"
 * import { applySessionAttributes, SessionStore } from "@thomasfosterau/effect-auth/SessionStore"
 * import { UserStore } from "@thomasfosterau/effect-auth/UserStore"
 * import { type Session, type User } from "@thomasfosterau/effect-auth/Types"
 * import * as DateTime from "effect/DateTime"
 *
 * // In-memory stores for the session service. A real app backs these with its database.
 * const sessions = new Map<string, Session>()
 * const users = new Map<string, User>()
 * const storeLayers = Layer.mergeAll(
 *   Layer.succeed(SessionStore, {
 *     create: (session) => Effect.sync(() => (sessions.set(session.id, session), session)),
 *     get: (id) => Effect.sync(() => Option.fromUndefinedOr(sessions.get(id))),
 *     update: (session) =>
 *       Effect.sync(() => (sessions.has(session.id) && sessions.set(session.id, session), session)),
 *     touch: (id, touch) =>
 *       Effect.sync(() => {
 *         const session = sessions.get(id)
 *         if (session === undefined || session.expiresAt < touch.lastActivityAt) return Option.none()
 *         const touched = { ...session, ...touch }
 *         sessions.set(id, touched)
 *         return Option.some(touched)
 *       }),
 *     setAttributes: (id, update) =>
 *       Effect.sync(() => {
 *         const written = Option.flatMap(Option.fromUndefinedOr(sessions.get(id)), (session) =>
 *           applySessionAttributes(session, update),
 *         )
 *         if (Option.isSome(written)) sessions.set(id, written.value)
 *         return written
 *       }),
 *     delete: (id) => Effect.sync(() => void sessions.delete(id)),
 *     deleteByUserId: (userId) =>
 *       Effect.sync(() => {
 *         for (const [id, session] of sessions) if (session.userId === userId) sessions.delete(id)
 *       }),
 *     listByUserId: (userId) =>
 *       Effect.sync(() => [...sessions.values()].filter((s) => s.userId === userId)),
 *   }),
 *   Layer.succeed(UserStore, { get: (id) => Effect.sync(() => Option.fromUndefinedOr(users.get(id))) }),
 * )
 *
 * // The app's services: SessionService and Hooks.
 * const myServiceLayer = SessionService.layer({
 *   sessionExpiresIn: { activePeriod: 7 * 86_400_000, idlePeriod: 86_400_000 },
 * }).pipe(Layer.provideMerge(Layer.mergeAll(storeLayers, Hooks.Default)))
 *
 * const AccountSchema = Schema.Struct({ id: Schema.String })
 * const MyApi = HttpApi.make("MyApi").add(
 *   HttpApiGroup.make("account").add(
 *     HttpApiEndpoint.get("getAccount", "/account", { success: AccountSchema }).middleware(
 *       AuthMiddleware,
 *     ),
 *   ),
 * )
 *
 * // Stand-in for the account group handlers: the signed-in user is `CurrentUser`.
 * const myGroupLayer = HttpApiBuilder.group(MyApi, "account", (handlers) =>
 *   handlers.handle("getAccount", () =>
 *     Effect.gen(function* () {
 *       const user = yield* CurrentUser
 *       return { id: user.id }
 *     }),
 *   ),
 * )
 *
 * const AppLayer = HttpApiBuilder.layer(MyApi).pipe(
 *   Layer.provide(myGroupLayer),
 *   Layer.provide(layer()),
 *   Layer.provide(myServiceLayer),
 *   Layer.provide(
 *     Layer.mergeAll(
 *       Path.layer,
 *       Etag.layerWeak,
 *       HttpPlatform.layer.pipe(Layer.provide(FileSystem.layerNoop({}))),
 *       FileSystem.layerNoop({}),
 *     ),
 *   ),
 * )
 *
 * const program = Effect.gen(function* () {
 *   const now = DateTime.nowUnsafe()
 *   users.set("u-1", { id: "u-1", name: "Ada", createdAt: now, updatedAt: now, attributes: {} })
 *   const sessionService = yield* SessionService
 *   return (yield* sessionService.createSession("u-1")).token
 * }).pipe(Effect.provide(myServiceLayer))
 *
 * const token = await Effect.runPromise(program)
 * const { handler, dispose } = HttpRouter.toWebHandler(AppLayer)
 * try {
 *   const signedIn = await handler(
 *     new Request("http://localhost/account", { headers: { authorization: `Bearer ${token}` } }),
 *   )
 *   assert.equal(signedIn.status, 200)
 *   assert.deepEqual(await signedIn.json(), { id: "u-1" })
 *   assert.equal((await handler(new Request("http://localhost/account"))).status, 401)
 * } finally {
 *   await dispose()
 * }
 * ```
 *
 * @since 0.1.0
 * @category constructors
 */
export const layer = (config?: CookieConfig): Layer.Layer<AuthMiddleware> =>
  Layer.succeed(AuthMiddleware, authHandlers(config));

/** The scheme handlers of {@link AuthMiddleware}, over one cookie configuration. */
const authHandlers = (config?: CookieConfig): AuthMiddleware["Service"] => {
  const cfg = resolveCookieConfig(config);

  return {
    // `sessionCookie` scheme handler: tried first by the security middleware
    // runtime. Reads the request directly so both the cookie AND Bearer/Token
    // header paths are covered, and the signed cookie cache is honoured.
    sessionCookie: Effect.fn("AuthMiddleware.sessionCookie")(function* (
      ...[handler]: SchemeHandlerArgs<"sessionCookie">
    ) {
      const request = yield* HttpServerRequest.HttpServerRequest;
      const maybeResolved = yield* resolveSessionFromRequest(request, cfg).pipe(
        Effect.catchTag("AuthError", requiredAuthFault(request)),
        Effect.tapErrorTag("Unauthorized", recordRefusal(request, cfg)),
      );
      if (Option.isNone(maybeResolved)) {
        return yield* new S.Unauthorized({ message: "Not authenticated" });
      }
      const { session, user } = maybeResolved.value;
      return yield* handler.pipe(
        Effect.provideService(CurrentSession, session),
        Effect.provideService(CurrentUser, user),
        Effect.provideService(MaybeCurrentSession, maybeResolved),
        Effect.provideService(CurrentPrincipal, principalOf(user)),
        Effect.provideService(CurrentCredential, sessionCredentialClass(session)),
        Effect.provideService(CurrentAuthentication, holderAuthentication(session)),
      );
    }),

    // `bearer` scheme handler: fallback tried when `sessionCookie` fails.
    // At this point no valid session was found via cookie or bearer in the
    // primary path, so this re-validates the pre-decoded Bearer credential.
    // The credential class is the session's own, whichever header carried
    // its token.
    bearer: Effect.fn("AuthMiddleware.bearer")(function* (
      ...[handler, { credential }]: SchemeHandlerArgs<"bearer">
    ) {
      const token = Redacted.value(credential);
      const request = yield* Effect.serviceOption(HttpServerRequest.HttpServerRequest);
      if (!token) {
        // The session path already met a store fault: answer it, not a 401.
        return yield* Option.isSome(request) && faultedRequests.has(request.value)
          ? new S.InternalServerError({ message: "Internal server error" })
          : new S.Unauthorized({ message: "Not authenticated" });
      }
      // The session path already refused this very token: the same answer,
      // without a second validation (digest, hook, store read, metric).
      const refused = Option.flatMap(request, (found) =>
        Option.fromUndefinedOr(refusedBearers.get(found)),
      );
      if (Option.isSome(refused) && refused.value.token === token) {
        return yield* refused.value.refusal;
      }
      const sessionService = yield* SessionService;
      const resolved = yield* sessionService.validateSession(token).pipe(
        Effect.catch(sessionValidationFailure),
        Effect.catchTag("AuthError", internalServerError),
        Effect.flatMap((validated) => carryReissued(cfg, token, validated)),
      );
      return yield* handler.pipe(
        Effect.provideService(CurrentSession, resolved.session),
        Effect.provideService(CurrentUser, resolved.user),
        Effect.provideService(MaybeCurrentSession, Option.some(resolved)),
        Effect.provideService(CurrentPrincipal, principalOf(resolved.user)),
        Effect.provideService(CurrentCredential, sessionCredentialClass(resolved.session)),
        Effect.provideService(CurrentAuthentication, holderAuthentication(resolved.session)),
      );
    }),
  };
};

/**
 * The identity of a middleware {@link makeAuthMiddleware} builds.
 *
 * @since 0.16.0
 * @category models
 */
export interface ConfiguredAuthMiddlewareId {
  readonly "~effect/http-api/HttpApiMiddleware": {
    readonly requires: SessionService | Hooks;
    readonly provides: AuthMiddlewareProvides;
    readonly error: readonly [typeof S.UnauthorizedError, typeof S.InternalError];
    readonly clientError: never;
    readonly requiredForClient: false;
  };
}

type AuthMiddlewareProvides =
  | CurrentSession
  | CurrentUser
  | MaybeCurrentSession
  | CurrentPrincipal
  | CurrentCredential;

/**
 * What {@link makeAuthMiddleware} returns: the middleware tag and its layer.
 *
 * @since 0.16.0
 * @category models
 */
export interface ConfiguredAuthMiddleware {
  readonly AuthMiddleware: HttpApiMiddleware.ServiceClass<
    ConfiguredAuthMiddlewareId,
    string,
    {
      requires: SessionService | Hooks;
      provides: AuthMiddlewareProvides;
      error: readonly [typeof S.UnauthorizedError, typeof S.InternalError];
      clientError: never;
      requiredForClient: false;
      security: ReturnType<typeof authSecurity>;
    }
  >;
  readonly layer: Layer.Layer<ConfiguredAuthMiddlewareId>;
}

/**
 * A required-auth middleware for an application whose session cookie differs
 * from the default: a tag like {@link AuthMiddleware}, whose OpenAPI cookie
 * scheme names the cookie `config` sets (`SessionCookies.resolveNaming`), and
 * the layer implementing it over the same `config`. Pass the same cookie
 * configuration the server is built with.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { HttpApi, HttpApiEndpoint, HttpApiGroup, OpenApi } from "effect/http-api"
 * import { makeAuthMiddleware } from "@thomasfosterau/effect-auth/http"
 *
 * const Auth = makeAuthMiddleware({ name: "app_session" })
 * const Api = HttpApi.make("Api").add(
 *   HttpApiGroup.make("account").add(
 *     HttpApiEndpoint.get("me", "/me").middleware(Auth.AuthMiddleware),
 *   ),
 * )
 * const schemes = OpenApi.fromApi(Api).components.securitySchemes
 * assert.deepEqual(schemes["sessionCookie"], { type: "apiKey", name: "__Host-app_session", in: "cookie" })
 * // Provide `Auth.layer` where the default `layer()` would go.
 * ```
 *
 * @since 0.16.0
 * @category constructors
 */
export const makeAuthMiddleware = (config?: CookieConfig): ConfiguredAuthMiddleware => {
  const cookie = sessionCookieSecurityFor(config);
  /**
   * Per-request, as {@link AuthMiddleware}.
   *
   * @effect-expect-leaking SessionService
   * @effect-expect-leaking Hooks
   * @effect-expect-leaking HttpServerRequest
   * @effect-expect-leaking ParsedSearchParams
   * @effect-expect-leaking RouteContext
   */
  class Configured extends HttpApiMiddleware.Service<
    ConfiguredAuthMiddlewareId,
    {
      requires: SessionService | Hooks;
      provides:
        | CurrentSession
        | CurrentUser
        | MaybeCurrentSession
        | CurrentPrincipal
        | CurrentCredential;
    }
  >()(`@effect-auth/AuthMiddleware(${cookie.key})`, {
    error: [S.UnauthorizedError, S.InternalError],
    security: authSecurity(cookie),
  }) {}
  return {
    AuthMiddleware: Configured,
    layer: Layer.succeed(Configured, authHandlers(config)),
  };
};

/**
 * Build the `Layer` that implements `OptionalAuthMiddleware`.
 *
 * Reads the session from the request (session cookie or
 * `Authorization: Bearer/Token` header) and validates it via `SessionService`
 * (honoring the signed cookie cache).
 *
 * Provides `MaybeCurrentSession` with `Option.some(resolved)` when
 * authenticated, or `Option.none()` when no session is present or it is
 * invalid. A session or user store fault fails the request with a logged `500`,
 * so an outage never serves signed-in callers as anonymous; pass
 * `onDegraded` to serve them as anonymous instead, reported there.
 *
 * @param config - Optional cookie configuration (name, secure, cache, …).
 *   Defaults match `HttpServer.make` defaults.
 * @param options - `onDegraded`, to degrade a store fault to anonymous.
 *
 * @example
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, FileSystem, Layer, Option, Path } from "effect"
 * import * as Schema from "effect/Schema"
 * import { Etag, HttpPlatform, HttpRouter } from "effect/http"
 * import { HttpApi, HttpApiBuilder, HttpApiEndpoint, HttpApiGroup } from "effect/http-api"
 * import { OptionalAuthMiddleware, optionalLayer } from "@thomasfosterau/effect-auth/http"
 * import { Hooks } from "@thomasfosterau/effect-auth/Hooks"
 * import { MaybeCurrentSession } from "@thomasfosterau/effect-auth/SessionContext"
 * import { SessionService } from "@thomasfosterau/effect-auth/SessionService"
 * import { applySessionAttributes, SessionStore } from "@thomasfosterau/effect-auth/SessionStore"
 * import { UserStore } from "@thomasfosterau/effect-auth/UserStore"
 * import { type Session, type User } from "@thomasfosterau/effect-auth/Types"
 * import * as DateTime from "effect/DateTime"
 *
 * // In-memory stores for the session service. A real app backs these with its database.
 * const sessions = new Map<string, Session>()
 * const users = new Map<string, User>()
 * const storeLayers = Layer.mergeAll(
 *   Layer.succeed(SessionStore, {
 *     create: (session) => Effect.sync(() => (sessions.set(session.id, session), session)),
 *     get: (id) => Effect.sync(() => Option.fromUndefinedOr(sessions.get(id))),
 *     update: (session) =>
 *       Effect.sync(() => (sessions.has(session.id) && sessions.set(session.id, session), session)),
 *     touch: (id, touch) =>
 *       Effect.sync(() => {
 *         const session = sessions.get(id)
 *         if (session === undefined || session.expiresAt < touch.lastActivityAt) return Option.none()
 *         const touched = { ...session, ...touch }
 *         sessions.set(id, touched)
 *         return Option.some(touched)
 *       }),
 *     setAttributes: (id, update) =>
 *       Effect.sync(() => {
 *         const written = Option.flatMap(Option.fromUndefinedOr(sessions.get(id)), (session) =>
 *           applySessionAttributes(session, update),
 *         )
 *         if (Option.isSome(written)) sessions.set(id, written.value)
 *         return written
 *       }),
 *     delete: (id) => Effect.sync(() => void sessions.delete(id)),
 *     deleteByUserId: (userId) =>
 *       Effect.sync(() => {
 *         for (const [id, session] of sessions) if (session.userId === userId) sessions.delete(id)
 *       }),
 *     listByUserId: (userId) =>
 *       Effect.sync(() => [...sessions.values()].filter((s) => s.userId === userId)),
 *   }),
 *   Layer.succeed(UserStore, { get: (id) => Effect.sync(() => Option.fromUndefinedOr(users.get(id))) }),
 * )
 *
 * // Stand-ins for the feed group handlers and the app's services.
 * const myServiceLayer = SessionService.layer({
 *   sessionExpiresIn: { activePeriod: 7 * 86_400_000, idlePeriod: 86_400_000 },
 * }).pipe(Layer.provideMerge(Layer.mergeAll(storeLayers, Hooks.Default)))
 *
 * // The feed is public, but a signed-in viewer sees their own name in it.
 * const FeedSchema = Schema.Struct({ viewer: Schema.NullOr(Schema.String) })
 * const MyApi = HttpApi.make("MyApi").add(
 *   HttpApiGroup.make("feed").add(
 *     HttpApiEndpoint.get("getFeed", "/feed", { success: FeedSchema }).middleware(
 *       OptionalAuthMiddleware,
 *     ),
 *   ),
 * )
 *
 * const myFeedGroupLayer = HttpApiBuilder.group(MyApi, "feed", (handlers) =>
 *   handlers.handle("getFeed", () =>
 *     Effect.gen(function* () {
 *       const viewer = yield* MaybeCurrentSession
 *       return { viewer: Option.isSome(viewer) ? viewer.value.user.id : null }
 *     }),
 *   ),
 * )
 *
 * const AppLayer = HttpApiBuilder.layer(MyApi).pipe(
 *   Layer.provide(myFeedGroupLayer),
 *   Layer.provide(optionalLayer()),
 *   Layer.provide(myServiceLayer),
 *   Layer.provide(
 *     Layer.mergeAll(
 *       Path.layer,
 *       Etag.layerWeak,
 *       HttpPlatform.layer.pipe(Layer.provide(FileSystem.layerNoop({}))),
 *       FileSystem.layerNoop({}),
 *     ),
 *   ),
 * )
 *
 * const program = Effect.gen(function* () {
 *   const now = DateTime.nowUnsafe()
 *   users.set("u-1", { id: "u-1", name: "Ada", createdAt: now, updatedAt: now, attributes: {} })
 *   const sessionService = yield* SessionService
 *   return (yield* sessionService.createSession("u-1")).token
 * }).pipe(Effect.provide(myServiceLayer))
 *
 * const token = await Effect.runPromise(program)
 * const { handler, dispose } = HttpRouter.toWebHandler(AppLayer)
 * try {
 *   const signedIn = await handler(
 *     new Request("http://localhost/feed", { headers: { authorization: `Bearer ${token}` } }),
 *   )
 *   assert.deepEqual(await signedIn.json(), { viewer: "u-1" })
 *
 *   // Anonymous requests are served too, with no viewer.
 *   const anonymous = await handler(new Request("http://localhost/feed"))
 *   assert.equal(anonymous.status, 200)
 *   assert.deepEqual(await anonymous.json(), { viewer: null })
 * } finally {
 *   await dispose()
 * }
 * ```
 *
 * @since 0.1.0
 * @category constructors
 */
export const optionalLayer = (
  config?: CookieConfig,
  options?: OptionalAuthOptions,
): Layer.Layer<OptionalAuthMiddleware> => {
  const cfg = resolveCookieConfig(config);
  const onDegraded = options?.onDegraded;

  return Layer.succeed(
    OptionalAuthMiddleware,
    Effect.fn("OptionalAuthMiddleware")(function* (handler, _opts) {
      const request = yield* HttpServerRequest.HttpServerRequest;
      // An absent or refused session is anonymous; a store fault is a 500
      // unless the app asked to degrade it.
      const maybeResolved = yield* resolveSessionFromRequest(request, cfg).pipe(
        Effect.catchTags({
          Unauthorized: () => Effect.succeed(Option.none<Types.SessionWithUser>()),
          AuthError: (error) =>
            onDegraded === undefined
              ? internalServerError(error)
              : onDegraded(Cause.fail(error)).pipe(Effect.as(Option.none<Types.SessionWithUser>())),
        }),
      );
      // `CurrentPrincipal`/`CurrentCredential` only exist when someone is
      // actually authenticated, so they are added to the context but never
      // subtracted from the handler's requirements (see
      // `OptionalAuthMiddleware`).
      const withPrincipal = <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> =>
        Option.isNone(maybeResolved)
          ? effect
          : effect.pipe(
              Effect.provideService(CurrentPrincipal, principalOf(maybeResolved.value.user)),
              Effect.provideService(
                CurrentCredential,
                sessionCredentialClass(maybeResolved.value.session),
              ),
              Effect.provideService(
                CurrentAuthentication,
                holderAuthentication(maybeResolved.value.session),
              ),
            );

      return yield* withPrincipal(
        handler.pipe(Effect.provideService(MaybeCurrentSession, maybeResolved)),
      );
    }),
  );
};
