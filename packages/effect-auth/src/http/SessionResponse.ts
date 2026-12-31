/**
 * The one way a response gains or loses a session: its cookies, headers and the documents a sign-in answers.
 *
 * @internal
 */
import * as Clock from "effect/Clock";
import * as DeviceBoundSession from "../DeviceBoundSession.ts";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { SecureRandom } from "effect/crypto";
import { HttpEffect, HttpServerRequest, HttpServerResponse } from "effect/http";
import { Handlers } from "@thomasfosterau/effect-jsonapi";
import type { PendingDocument, SignedInDocument } from "./HttpApi.ts";
import { noStore, withNoStore } from "./CacheControl.ts";
import * as R from "./Resources.ts";
import { RootSecret } from "../RootSecret.ts";
import type { SecondFactorChallenge } from "../email/EmailPassword.ts";
import { IdentifierStore } from "../Identifier.ts";
import { OidcProviderService } from "../OidcProvider.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import * as Types from "../Types.ts";
import {
  type ClearSiteDataDirective,
  SignOutClearSiteData,
  DeviceBoundSessions,
} from "./ServerSettings.ts";
import {
  type ResolvedCookieConfig,
  setResponseCookie,
  browserStateCookieName,
  browserStateCookieOptions,
  clearCookieOptions,
  dataCookieName,
  readDeviceSessionIds,
  multiCookieName,
  sessionCookieOptions,
  sessionOnlyCookieOptions,
  lastMethodCookieName,
  lastMethodCookieOptions,
  BEARER_TOKEN_HEADER,
} from "./CookieConfig.ts";
import { loadUserResource, sessionResource } from "./UserResources.ts";
import { renewFedCmLogin, withFedCmLogin } from "./FedCmLogin.ts";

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
    : Array.flatMap(directives, (directive): ReadonlyArray<ClearSiteDataDirective> =>
        directive === "cookies"
          ? []
          : directive === "*"
            ? ["cache", "storage", "executionContexts", "clientHints"]
            : [directive],
      );
  const unique = Array.dedupe(kept);
  return Array.isReadonlyArrayNonEmpty(unique)
    ? Option.some(unique.map((clearSiteDataDirective) => `"${clearSiteDataDirective}"`).join(", "))
    : Option.none();
};

/** Send the sign-out's `Clear-Site-Data`, when it names anything. */
export const clearSiteDataOnSignOut = (
  cfg: ResolvedCookieConfig,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  Effect.gen(function* () {
    const value = signOutClearSiteDataValue(yield* SignOutClearSiteData, cfg);
    if (Option.isNone(value)) return;
    yield* HttpEffect.appendPreResponseHandler((_request, response) =>
      Effect.succeed(HttpServerResponse.setHeader(response, "clear-site-data", value.value)),
    );
  });

/** A new state for the browser at the OIDC provider; `None` without `sessionManagement`. */
const newBrowserState = Effect.map(Effect.serviceOption(OidcProviderService), (provider) =>
  Option.map(
    Option.filter(provider, (service) => service.sessionManagementEnabled),
    () => SecureRandom.uuidV4Unsafe(),
  ),
);

/** Give the browser a new state at the OIDC provider, and answer it. */
export const renewBrowserState = (cfg: ResolvedCookieConfig) =>
  Effect.tap(
    newBrowserState,
    Option.match({
      onNone: () => Effect.void,
      onSome: (state) =>
        setResponseCookie(browserStateCookieName(cfg), state, browserStateCookieOptions(cfg)),
    }),
  );

/**
 * Clear the session cookies the way signing out always has: the session
 * cookie, the session-data cache cookie, and (multi-session) the signed-out
 * session's entry in the device list, keeping the other accounts.
 */
export const clearSessionCookies = (
  request: HttpServerRequest.HttpServerRequest,
  cfg: ResolvedCookieConfig,
  signedOut?: string,
): Effect.Effect<void, never, HttpServerRequest.HttpServerRequest> =>
  Effect.gen(function* () {
    yield* setResponseCookie(cfg.name, "", clearCookieOptions(cfg));
    yield* renewBrowserState(cfg);
    yield* renewFedCmLogin(cfg, Option.none());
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

/** What a sign-in, sign-up or verification produced, before it is answered. */
export interface SignInOutcome {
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
export const issueSession = (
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
export const signedIn = (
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
export const answerSignIn = (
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

/**
 * Carry a new session on `response`: the session cookie (a browser-session one
 * when `rememberMe` is `false`), the device's multi-session list, the
 * last-login-method hint and, in bearer mode, the `set-auth-token` header.
 * These headers are the only places the raw token is written. The
 * response is marked `no-store`.
 */
export const decorateSessionResponse = (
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
    // Set here, not through `renewBrowserState`: this may itself run as the response leaves.
    const state = yield* newBrowserState;
    if (Option.isSome(state)) {
      response = yield* HttpServerResponse.setCookie(
        response,
        browserStateCookieName(cfg),
        state.value,
        browserStateCookieOptions(cfg),
      );
    }
    response = yield* withFedCmLogin(
      response,
      cfg,
      Option.some({ session, token, persistent: rememberMe !== false }),
    );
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
