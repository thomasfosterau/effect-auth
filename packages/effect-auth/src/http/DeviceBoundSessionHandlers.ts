/**
 * Registration and refresh of device-bound sessions (W3C DBSC).
 *
 * @internal
 */
import * as Clock from "effect/Clock";
import * as DeviceBoundSession from "../DeviceBoundSession.ts";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { HttpServerRequest, HttpServerResponse } from "effect/http";
import { noStore, withNoStore } from "./CacheControl.ts";
import * as S from "./HttpApiSchema.ts";
import { SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { RootSecret } from "../RootSecret.ts";
import { OidcJwtReplayStore } from "../OidcProvider.ts";
import * as Errors from "../Errors.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import { hashToken } from "../TokenHash.ts";
import * as Types from "../Types.ts";
import { type ResolvedCookieConfig, boundCookieName, clearDataCookie } from "./CookieConfig.ts";
import { DeviceBoundSessions } from "./ServerSettings.ts";
import { sessionIds } from "./RequestSession.ts";

/**
 * The bound cookie's attributes, as the instructions name them to the browser
 * and as it is set.
 */
const boundCookieAttributes = (cfg: ResolvedCookieConfig): string =>
  `Path=${cfg.path}; HttpOnly; SameSite=Lax${cfg.secure ? "; Secure" : ""}`;

/**
 * The session `token` names when it validates, `None` on a refusal; a store
 * fault stays an `AuthError` (a `500`, never a refusal).
 */
const validatedOrNone = (token: string) =>
  Effect.gen(function* () {
    const sessions = yield* SessionService;
    return yield* sessions.validateSession(token).pipe(
      Effect.asSome,
      Effect.catchIf(
        (error) => !Predicate.isTagged(error, "AuthError"),
        () => Effect.succeedNone,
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
export const registerDeviceBoundSession = (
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
    // Of two registrations for one session, only the first binds its key.
    const bound = yield* deps.store.setAttributes(session.id, {
      set: { [Types.DEVICE_BOUND_KEY_ATTRIBUTE]: verified.value.key },
      unlessPresent: Types.DEVICE_BOUND_KEY_ATTRIBUTE,
    });
    if (Option.isNone(bound)) {
      return Option.isNone(yield* deps.store.get(session.id))
        ? deviceBindingRefusal(401, "No session to bind")
        : deviceBindingRefusal(400, "This session is already bound");
    }
    // The snapshot of the unbound session would answer without the bound cookie.
    yield* clearDataCookie(cfg);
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
export const refreshDeviceBoundSession = (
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
    if (!Array.contains(yield* sessionIds(token), sessionId)) {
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
