/**
 * The one way a handler learns who is calling: session resolution, its refusals and the guards on it.
 *
 * @internal
 */
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Match from "effect/Match";
import * as Option from "effect/Option";
import { resolveMessage } from "../Messages.ts";
import { type AuthError, ErrorCode } from "../Errors.ts";
import * as Impersonation from "../Impersonation.ts";
import { CurrentSession } from "../SessionContext.ts";
import { HttpEffect, HttpServerRequest, HttpServerResponse } from "effect/http";
import { noStore, withNoStore } from "./CacheControl.ts";
import * as S from "./HttpApiSchema.ts";
import { Hooks } from "../Hooks.ts";
import { SessionService } from "../SessionService.ts";
import * as Reauthentication from "../Reauthentication.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { hashToken, allTokenDigests } from "../TokenHash.ts";
import { decodeSessionCacheCookie, sessionCacheGateAttributes } from "../SessionCookieCache.ts";
import * as Types from "../Types.ts";
import { forbiddenFor, internalServerError } from "./Failures.ts";
import {
  type ResolvedCookieConfig,
  sessionIdFromRequest,
  dataCookieName,
  sessionCookieOptions,
  readDeviceSessionIds,
  multiCookieName,
  BEARER_TOKEN_HEADER,
} from "./CookieConfig.ts";
import { withFedCmLogin } from "./FedCmLogin.ts";

/** The SHA-256 digest of a token, for an id that is not a stored session's. */
export const digestToken = (token: string): Effect.Effect<string> =>
  PlatformCrypto.provide(hashToken(token));

/**
 * Every id a session token may be stored under, whatever the crypto profile
 * the services were built with: this tier has no profile of its own to read.
 */
export const sessionIds = (token: string): Effect.Effect<ReadonlyArray<string>> =>
  PlatformCrypto.provide(allTokenDigests(token));

/**
 * `403` when `session` is an administrator's impersonation, which may not
 * change the account's credentials or identity (`Impersonation`).
 */
export const refuseWhileImpersonating = (session: Types.Session) =>
  Impersonation.assertNotImpersonating(session).pipe(
    Effect.catchTag("ImpersonationForbiddenError", forbiddenFor),
  );

/**
 * Run a service call as the caller's `session`: the session in
 * `CurrentSession`, so a service's own `Impersonation.guardCurrentSession`
 * judges the session the request arrived on, not an empty context.
 */
export const actingAs =
  (session: Types.Session) =>
  <A, E, R>(effect: Effect.Effect<A, E, R>): Effect.Effect<A, E, Exclude<R, CurrentSession>> =>
    Effect.provideService(effect, CurrentSession, session);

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
export const resolveSession = (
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
export const resolveAnySession = (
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
export const requireSession = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
): Effect.Effect<
  Types.SessionWithUser,
  S.Unauthorized | S.Forbidden | S.InternalServerError,
  SessionService | Hooks | HttpServerRequest.HttpServerRequest
> => resolveSession(request, cfg).pipe(Effect.map((result) => result.resolved));

/**
 * `403` (`REAUTHENTICATION_REQUIRED`) unless `session` signed in or
 * re-authenticated (`POST /reauthentications`) within
 * `Reauthentication.ReauthenticationMaxAge` (five minutes by default). The
 * caller has already settled the session's class and impersonation, so
 * this asks only when.
 */
export const requireRecentSignIn = (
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
export const requireInteractiveCredential = (
  session: Types.Session,
): Effect.Effect<void, S.Forbidden> =>
  Types.sessionCredentialClass(session) === "interactive"
    ? Effect.void
    : Effect.fail(
        new S.Forbidden({
          message: "This operation requires an interactive session",
          code: ErrorCode.INTERACTIVE_SESSION_REQUIRED,
        }),
      );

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
export const reissueSessionCredentials = (
  cfg: ResolvedCookieConfig,
  reissues: ReadonlyArray<Reissue>,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  HttpEffect.appendPreResponseHandler((request, response) =>
    Effect.gen(function* () {
      const replaced = (token: string) => reissues.find((reissue) => reissue.presented === token);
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
        next = yield* withFedCmLogin(
          next,
          cfg,
          Option.some({ ...fromCookie.issued, persistent: true }),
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
