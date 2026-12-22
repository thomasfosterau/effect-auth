import * as Arr from "effect/Array";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as P from "effect/Predicate";
import { Digest, SecureRandom } from "effect/crypto";
import * as R from "effect/Record";
import * as Result from "effect/Result";
import { decodeMillis, describeDuration } from "./Lifetime.ts";
import type * as Types from "./Types.ts";
import {
  AUTHENTICATION_METHODS_ATTRIBUTE,
  CREDENTIAL_CLASS_ATTRIBUTE,
  CLIENT_CONTEXT_ATTRIBUTE,
  DPOP_JKT_ATTRIBUTE,
  IMPERSONATED_BY_ATTRIBUTE,
  IMPERSONATOR_SESSION_ATTRIBUTE,
  SESSION_ISSUANCE_ATTRIBUTES,
} from "./Types.ts";
import { CurrentClientRequest, summarizer } from "./ClientContext.ts";
import { PresentedDpopKey, requirePresentedKey } from "./SessionBinding.ts";
import { requireBoundCookie } from "./DeviceBoundSession.ts";
import * as Errors from "./Errors.ts";
import { Hooks, type HookError, notifyAfter } from "./Hooks.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { findByDigest, storedDigest, tokenDigests, tokenHasher } from "./TokenHash.ts";
import { randomBase64UrlToken } from "./RandomToken.ts";
import * as Obs from "./Observability.ts";
import { SessionStore, SessionUserReader } from "./SessionStore.ts";
import { UserStore } from "./UserStore.ts";
import { requireGoodStanding, requirePermittedMethods } from "./UserStanding.ts";
import { AccountActivityStore } from "./AccountActivityStore.ts";

/** `sessionExpiresIn` decoded to milliseconds, `updateAge` defaulted. */
interface SessionPeriods {
  readonly activePeriod: number;
  readonly idlePeriod: number;
  readonly updateAge: number;
}

const DAY_MILLIS = 24 * 60 * 60 * 1000;

/**
 * `sessionExpiresIn` in milliseconds, or its first problem: `activePeriod`
 * and `idlePeriod` must be finite and positive, and `updateAge`, when set,
 * finite and not negative. A `NaN` period (an unset `Number(env)`) would make
 * every expiry comparison false, so sessions would never expire. The refresh
 * write throttle defaults to half the idle period capped at one day, so an
 * active session is written at most daily.
 */
const resolveSessionPeriods = (
  config: Types.SessionConfig["sessionExpiresIn"],
): Result.Result<SessionPeriods, string> => {
  const activePeriod = decodeMillis(config.activePeriod).pipe(Option.filter((ms) => ms > 0));
  if (Option.isNone(activePeriod)) {
    return Result.fail(
      `sessionExpiresIn.activePeriod must be a finite, positive duration (got ${describeDuration(config.activePeriod)})`,
    );
  }
  const idlePeriod = decodeMillis(config.idlePeriod).pipe(Option.filter((ms) => ms > 0));
  if (Option.isNone(idlePeriod)) {
    return Result.fail(
      `sessionExpiresIn.idlePeriod must be a finite, positive duration (got ${describeDuration(config.idlePeriod)})`,
    );
  }
  const updateAge =
    config.updateAge === undefined
      ? Option.some(Math.min(idlePeriod.value / 2, DAY_MILLIS))
      : decodeMillis(config.updateAge).pipe(Option.filter((ms) => ms >= 0));
  if (Option.isNone(updateAge)) {
    return Result.fail(
      `sessionExpiresIn.updateAge must be a finite duration, 0 or more (got ${describeDuration(config.updateAge)})`,
    );
  }
  // The idle check reads the stored `lastActivityAt`, which moves only once
  // per `updateAge`: a throttle as long as the idle period would expire a
  // session in constant use.
  if (updateAge.value >= idlePeriod.value) {
    return Result.fail(
      `sessionExpiresIn.updateAge must be shorter than idlePeriod (got ${describeDuration(config.updateAge)} against ${describeDuration(config.idlePeriod)})`,
    );
  }
  return Result.succeed({
    activePeriod: activePeriod.value,
    idlePeriod: idlePeriod.value,
    updateAge: updateAge.value,
  });
};

/** The first problem with `maxSessionsPerUser`, or `None` when it is sound. */
const sessionLimitProblem = (
  limit: Types.SessionConfig["maxSessionsPerUser"],
  store: typeof SessionStore.Service,
): Option.Option<string> => {
  if (limit === undefined) return Option.none();
  if (!(Number.isSafeInteger(limit.max) && limit.max > 0)) {
    return Option.some(
      `maxSessionsPerUser.max must be a positive integer (got ${String(limit.max)})`,
    );
  }
  return store.createWithinLimit === undefined
    ? Option.some("maxSessionsPerUser needs a SessionStore that implements createWithinLimit")
    : Option.none();
};

/** The pool a session counts in under `maxSessionsPerUser`. */
type SessionPool = "interactive" | "machine" | "impersonation";

const poolOf = (attributes: Types.Attributes): SessionPool =>
  P.isString(attributes[IMPERSONATED_BY_ATTRIBUTE])
    ? "impersonation"
    : attributes[CREDENTIAL_CLASS_ATTRIBUTE] === "machine"
      ? "machine"
      : "interactive";

/** Whether `limit` caps `pool`: the interactive pool always, the others when set to `"capped"`. */
const isCapped = (limit: Types.SessionLimitConfig, pool: SessionPool): boolean =>
  pool === "interactive" || (limit[pool] ?? "exempt") === "capped";

/**
 * The absolute deadline (epoch ms) an impersonation session carries in
 * `attributes.impersonationExpiresAt`, which `AdminService.impersonateUser`
 * sets. The session never outlives it, whatever the session configuration.
 */
const impersonationDeadline = (attributes: Types.Attributes): Option.Option<number> =>
  Option.filter(
    R.get(attributes, "impersonationExpiresAt"),
    (deadline): deadline is number => P.isNumber(deadline) && Number.isFinite(deadline),
  );

/** `millis`, or `deadline` when it comes first. */
const capAt = (millis: number, deadline: Option.Option<number>): number =>
  Option.match(deadline, { onNone: () => millis, onSome: (at) => Math.min(millis, at) });

/**
 * Run a best-effort store write whose failure must not fail the request, and
 * log the failure rather than drop it.
 */
const bestEffort = (
  write: Effect.Effect<unknown, Errors.AuthError>,
  what: string,
): Effect.Effect<void> =>
  write.pipe(
    Effect.asVoid,
    Effect.catch((error) => Effect.logWarning(`[effect-auth] ${what} failed`, error)),
  );

/** The proof methods a session's attributes record (`authenticationMethods`). */
const recordedMethods = (attributes: Types.Attributes): ReadonlyArray<string> => {
  const methods = attributes[AUTHENTICATION_METHODS_ATTRIBUTE];
  return Arr.isArray(methods) ? methods.filter(P.isString) : [];
};

/**
 * Whether a session with these attributes is one its user signed in to:
 * neither a machine session (a device grant's) nor an administrator's
 * impersonation.
 */
const isUserSignIn = (attributes: Types.Attributes): boolean =>
  attributes[CREDENTIAL_CLASS_ATTRIBUTE] !== "machine" &&
  !P.isString(attributes[IMPERSONATED_BY_ATTRIBUTE]);

/**
 * Create a SessionService implementation. Dies at layer build when
 * `sessionExpiresIn` is not sound, so a misconfigured app fails to
 * start rather than issue sessions that never expire.
 */
export const make = (
  config: Types.SessionConfig,
): Effect.Effect<
  typeof SessionService.Service,
  never,
  SessionStore | UserStore | Hooks | SecureRandom.SecureRandom | Digest.Digest
> =>
  Effect.gen(function* () {
    const resolvedPeriods = resolveSessionPeriods(config.sessionExpiresIn);
    if (Result.isFailure(resolvedPeriods)) {
      return yield* Effect.die(new Errors.SessionConfigError({ message: resolvedPeriods.failure }));
    }
    const periods = resolvedPeriods.success;
    const sessionStore = yield* SessionStore;
    const limitProblem = sessionLimitProblem(config.maxSessionsPerUser, sessionStore);
    if (Option.isSome(limitProblem)) {
      return yield* Effect.die(new Errors.SessionConfigError({ message: limitProblem.value }));
    }
    const hashToken = yield* tokenHasher;
    const candidateDigests = yield* tokenDigests;
    const userStore = yield* UserStore;
    const hooks = yield* Hooks;
    const crypto = yield* SecureRandom.SecureRandom;
    const activity = yield* Effect.serviceOption(AccountActivityStore);
    const sessionUserReader = yield* Effect.serviceOption(SessionUserReader);
    const summarizeClient = yield* summarizer;

    /**
     * The session stored under `tokenHash`, with the read of its user: one
     * joined statement when a {@link SessionUserReader} is provided, else the
     * session now and the user from `UserStore` when asked.
     */
    const readSession = (tokenHash: string) =>
      Option.match(sessionUserReader, {
        onNone: () =>
          sessionStore
            .get(tokenHash)
            .pipe(
              Effect.map(
                Option.map((session) => ({ session, user: userStore.get(session.userId) })),
              ),
            ),
        onSome: (reader) =>
          reader
            .get(tokenHash)
            .pipe(
              Effect.map(
                Option.map(({ session, user }) => ({ session, user: Effect.succeed(user) })),
              ),
            ),
      });

    const generateSessionId = (): Effect.Effect<string> => randomBase64UrlToken(crypto);

    /** Report sessions ended before their expiry to `afterSessionsEnded`. */
    const sessionsEnded = (
      sessionIds: ReadonlyArray<string>,
      userId: Option.Option<string>,
    ): Effect.Effect<void> =>
      Arr.isReadonlyArrayEmpty(sessionIds)
        ? Effect.void
        : notifyAfter(hooks.afterSessionsEnded, {
            scope: "sessions",
            sessionIds,
            ...(Option.isSome(userId) && { userId: userId.value }),
          });

    /**
     * Store `session`, holding its user to `maxSessionsPerUser`: in one store
     * step, so concurrent sign-ins cannot both slip under the cap. Each
     * session it evicts is reported to `afterSessionEvicted`.
     */
    const storeWithinLimit = (
      session: Types.Session,
    ): Effect.Effect<void, Errors.AuthError | Errors.SessionLimitError> => {
      const limit = config.maxSessionsPerUser;
      const pool = poolOf(session.attributes);
      const createWithinLimit = sessionStore.createWithinLimit;
      if (limit === undefined || createWithinLimit === undefined || !isCapped(limit, pool)) {
        return Effect.asVoid(sessionStore.create(session));
      }
      return Effect.gen(function* () {
        const outcome = yield* createWithinLimit(session, {
          max: limit.max,
          policy: limit.policy ?? "evictOldest",
          counts: (held) => poolOf(held.attributes) === pool,
          now: session.createdAt,
        });
        if (Option.isNone(outcome)) {
          return yield* new Errors.SessionLimitError({
            message: "You are signed in on too many devices; sign out of one to continue",
          });
        }
        yield* Effect.forEach(
          outcome.value,
          (evicted) =>
            notifyAfter(hooks.afterSessionEvicted, {
              userId: session.userId,
              sessionId: evicted.id,
              replacedBy: session.id,
              reason: "session-limit",
            }),
          { concurrency: 1, discard: true },
        );
        return yield* sessionsEnded(
          Arr.map(outcome.value, (evicted) => evicted.id),
          Option.some(session.userId),
        );
      });
    };

    return {
      createSession: Effect.fn("SessionService.createSession")(
        (rawUserId: string, rawAttributes: Types.Attributes = {}) =>
          Effect.gen(function* () {
            const args = yield* hooks.beforeCreateSession({
              userId: rawUserId,
              attributes: rawAttributes,
            });

            // Where the session was issued from, coarsely; never a raw
            // address or a full user agent (`ClientContext`).
            const client = yield* summarizeClient(yield* CurrentClientRequest);
            // A request that proved a DPoP key binds what it is issued to it.
            const presentedKey = yield* PresentedDpopKey;
            const attributes: Types.Attributes = {
              ...args.attributes,
              ...Option.match(client, {
                onNone: () => ({}),
                onSome: (context) => ({ [CLIENT_CONTEXT_ATTRIBUTE]: context }),
              }),
              ...Option.match(presentedKey, {
                onNone: () => ({}),
                onSome: (key) => ({ [DPOP_JKT_ATTRIBUTE]: key.thumbprint }),
              }),
            };
            // A banned or SCIM-deactivated user gets no session, whichever
            // sign-in method asked for it; a phishing-resistant-only user
            // gets one only from a proof that resists phishing.
            const user = yield* userStore.get(args.userId);
            const signIn = isUserSignIn(attributes);
            if (Option.isSome(user)) {
              yield* requireGoodStanding(user.value);
              if (signIn) yield* requirePermittedMethods(user.value, recordedMethods(attributes));
            }

            const rawToken = yield* generateSessionId();
            const now = yield* DateTime.now;
            const expiresAt = DateTime.mapEpochMillis(now, (millis) =>
              // The idle deadline from now, as every refresh sets it: a session
              // never used again reads as expired when `validateSession`
              // would refuse it.
              capAt(
                millis + Math.min(periods.idlePeriod, periods.activePeriod),
                impersonationDeadline(attributes),
              ),
            );

            const session: Types.Session = {
              id: yield* hashToken(rawToken), // the store, and every reader, sees only the digest
              userId: args.userId,
              expiresAt,
              createdAt: now,
              lastActivityAt: now,
              attributes,
            };

            yield* storeWithinLimit(session);
            // The idle-account sweep reads the last sign-in; a failed write
            // must not fail the sign-in it records.
            if (signIn && Option.isSome(activity)) {
              yield* bestEffort(
                activity.value.recordSignIn(args.userId, now),
                "recording a sign-in",
              );
            }
            // The raw token travels beside the record, never as its id.
            const created = yield* hooks.afterCreateSession(session);
            return { session: created, token: rawToken } satisfies Types.IssuedSession;
          }).pipe(
            Effect.withSpan(Obs.spanNames.createSession),
            Effect.tap(() => Obs.recordSessionCreated),
          ),
      ),

      validateSession: Effect.fn("SessionService.validateSession")((rawSessionId: string) =>
        Effect.gen(function* () {
          // Look up the session by its token hash; never expose the raw token
          // to the store or to a hook. The hook observes or denies:
          // what it returns is not read back, so it cannot redirect the lookup.
          const digests = yield* candidateDigests(rawSessionId);
          // With one digest the read follows the hook. With several (the
          // `cnsa2` rotation) the read that finds the digest is the read:
          // the hook still sees only the digest and can still deny.
          const located = Arr.isReadonlyArrayNonEmpty(Arr.drop(digests, 1))
            ? Option.some(yield* findByDigest(digests, readSession))
            : Option.none();
          const tokenHash = Option.match(Option.flatten(located), {
            onNone: () => Arr.headNonEmpty(digests),
            onSome: ({ digest }) => digest,
          });
          yield* hooks.beforeValidateSession({ sessionId: tokenHash });
          const foundSession = Option.isSome(located)
            ? Option.map(located.value, ({ value }) => value)
            : yield* readSession(tokenHash);
          if (Option.isNone(foundSession)) {
            return yield* new Errors.SessionNotFoundError({
              message: "Session not found",
              sessionId: tokenHash,
            });
          }
          const { session, user: readUser } = foundSession.value;
          // A DPoP-bound session answers only a proof by its key.
          yield* requirePresentedKey(session);
          // A device-bound session answers only beside its current bound cookie.
          yield* requireBoundCookie(session);

          // Check if session is expired
          const now = yield* DateTime.now;
          const nowMs = DateTime.toEpochMillis(now);
          if (DateTime.isLessThan(session.expiresAt, now)) {
            yield* bestEffort(sessionStore.delete(tokenHash), "deleting an expired session");
            return yield* new Errors.SessionExpiredError({
              message: "Session has expired",
              sessionId: tokenHash,
            });
          }

          // Check if session has been idle for too long
          const timeSinceLastActivity = nowMs - DateTime.toEpochMillis(session.lastActivityAt);
          if (timeSinceLastActivity > periods.idlePeriod) {
            yield* bestEffort(sessionStore.delete(tokenHash), "deleting an expired session");
            return yield* new Errors.SessionExpiredError({
              message: "Session expired due to inactivity",
              sessionId: tokenHash,
            });
          }

          // Check if session has exceeded its absolute maximum lifetime
          const sessionLifetime = nowMs - DateTime.toEpochMillis(session.createdAt);
          if (sessionLifetime > periods.activePeriod) {
            yield* bestEffort(sessionStore.delete(tokenHash), "deleting an expired session");
            return yield* new Errors.SessionExpiredError({
              message: "Session exceeded maximum lifetime",
              sessionId: tokenHash,
            });
          }

          // An impersonation ends at its own deadline.
          const deadline = impersonationDeadline(session.attributes);
          if (Option.exists(deadline, (at) => nowMs > at)) {
            yield* bestEffort(sessionStore.delete(tokenHash), "deleting an expired session");
            return yield* new Errors.SessionExpiredError({
              message: "Impersonation has expired",
              sessionId: tokenHash,
            });
          }

          // An impersonation ends with the administrator's own session: when
          // they sign out, are banned or demoted (both revoke their sessions),
          // or their session expires, so does the session acting as the user.
          const actorSessionId = session.attributes[IMPERSONATOR_SESSION_ATTRIBUTE];
          if (P.isString(actorSessionId)) {
            const actorSession = yield* sessionStore.get(actorSessionId);
            if (
              Option.isNone(actorSession) ||
              DateTime.isLessThan(actorSession.value.expiresAt, now)
            ) {
              yield* bestEffort(sessionStore.delete(tokenHash), "deleting an ended impersonation");
              return yield* new Errors.SessionExpiredError({
                message: "Impersonation has ended",
                sessionId: tokenHash,
              });
            }
          }

          // Extend expiration (capped at absolute max lifetime).
          const newExpiresAt = DateTime.mapEpochMillis(now, (millis) =>
            capAt(
              Math.min(
                millis + periods.idlePeriod,
                DateTime.toEpochMillis(session.createdAt) + periods.activePeriod,
              ),
              deadline,
            ),
          );

          const refreshed: Types.Session = {
            ...session,
            lastActivityAt: now,
            expiresAt: newExpiresAt,
          };

          // Throttle store writes: skip the refresh when the session was
          // refreshed within the last `updateAge` ms.
          // `touch` moves only the two expiry columns, so a concurrent
          // attribute write is never undone, and never recreates a session
          // revoked since the read: its `None` is a revoked session. A failed
          // write is logged and the request goes on with the refreshed copy.
          const updateAge = periods.updateAge;
          const timeSinceUpdate = nowMs - DateTime.toEpochMillis(session.lastActivityAt);
          const stored =
            timeSinceUpdate < updateAge
              ? Option.some(refreshed)
              : yield* sessionStore
                  .touch(tokenHash, { lastActivityAt: now, expiresAt: newExpiresAt })
                  .pipe(
                    Effect.catch((error) =>
                      Effect.logWarning("[effect-auth] refreshing a session failed", error).pipe(
                        Effect.as(Option.some(refreshed)),
                      ),
                    ),
                  );
          if (Option.isNone(stored)) {
            return yield* new Errors.SessionNotFoundError({
              message: "Session not found",
              sessionId: tokenHash,
            });
          }
          const updatedSession = stored.value;

          const foundUser = yield* readUser;
          if (Option.isNone(foundUser)) {
            return yield* new Errors.UserNotFoundError({
              message: "User not found",
              userId: session.userId,
            });
          }
          const user = foundUser.value;
          yield* requireGoodStanding(user);

          // The session answers under its stored id: the caller already holds
          // the token it presented.
          return yield* hooks.afterValidateSession({ session: updatedSession, user });
        }).pipe(
          Effect.withSpan(Obs.spanNames.validateSession),
          Effect.tap(() => Obs.recordSessionValidated("success")),
          Effect.tapError((e) =>
            P.isTagged(e, "SessionNotFoundError")
              ? Obs.recordSessionValidated("not_found")
              : P.isTagged(e, "SessionExpiredError")
                ? Obs.recordSessionValidated("expired")
                : Effect.void,
          ),
        ),
      ),

      invalidateSession: Effect.fn("SessionService.invalidateSession")((rawSessionId: string) =>
        Effect.gen(function* () {
          // Every hook gets the stored id, so none can record the credential;
          // `beforeSignOut` observes or denies, and is not read back.
          const storedId = yield* storedDigest(
            yield* candidateDigests(rawSessionId),
            sessionStore.get,
          );
          yield* hooks.beforeSignOut({ sessionId: storedId });
          // Read for the hook alone, so a failed read never stops a sign-out.
          const ended = yield* sessionStore
            .get(storedId)
            .pipe(
              Effect.catch((error) =>
                Effect.logWarning(
                  "[effect-auth] reading a session being signed out failed",
                  error,
                ).pipe(Effect.as(Option.none<Types.Session>())),
              ),
            );
          yield* sessionStore.delete(storedId);
          // First: a failing `afterSignOut` must not hide that the session ended.
          yield* sessionsEnded(
            [storedId],
            Option.map(ended, (session) => session.userId),
          );
          yield* hooks.afterSignOut({ sessionId: storedId });
        }).pipe(
          Effect.withSpan(Obs.spanNames.signOut),
          Effect.tap(() => Obs.recordSessionInvalidated),
        ),
      ),

      invalidateUserSessions: Effect.fn("SessionService.invalidateUserSessions")((userId: string) =>
        Effect.andThen(
          sessionStore.deleteByUserId(userId),
          notifyAfter(hooks.afterSessionsEnded, { scope: "user", userId }),
        ),
      ),

      listSessions: Effect.fn("SessionService.listSessions")(function* (userId: string) {
        const sessions = yield* sessionStore.listByUserId(userId);
        const now = yield* Clock.currentTimeMillis;
        return sessions.filter((session) => DateTime.toEpochMillis(session.expiresAt) >= now);
      }),

      revokeSessionById: Effect.fn("SessionService.revokeSessionById")(function* (
        userId: string,
        storedSessionId: string,
      ) {
        const sessions = yield* sessionStore.listByUserId(userId);
        const held = sessions.some((session) => session.id === storedSessionId);
        if (held) {
          yield* sessionStore.delete(storedSessionId);
          yield* sessionsEnded([storedSessionId], Option.some(userId));
        }
        return held;
      }),

      revokeOtherSessions: Effect.fn("SessionService.revokeOtherSessions")(function* (
        userId: string,
        keepSessionId: string,
      ) {
        const sessions = yield* sessionStore.listByUserId(userId);
        const others = sessions.filter((session) => session.id !== keepSessionId);
        yield* Effect.forEach(
          others,
          (session) =>
            Effect.andThen(
              sessionStore.delete(session.id),
              sessionsEnded([session.id], Option.some(userId)),
            ),
          { concurrency: 1, discard: true },
        );
      }),

      setSessionAttributes: Effect.fn("SessionService.setSessionAttributes")(function* (
        storedSessionId: string,
        attributes: Types.Attributes,
      ) {
        const foundSession = yield* sessionStore.get(storedSessionId);
        if (Option.isNone(foundSession)) {
          return yield* new Errors.SessionNotFoundError({
            message: "Session not found",
            sessionId: storedSessionId,
          });
        }
        const session = foundSession.value;
        // The issuance attributes (credential class, device grant,
        // impersonation marks) stay as the issuing flow wrote them, so no
        // caller can upgrade a session or lift an impersonation.
        const updated: Types.Session = {
          ...session,
          attributes: {
            ...session.attributes,
            ...R.filter(attributes, (_, key) => !SESSION_ISSUANCE_ATTRIBUTES.includes(key)),
          },
        };
        return yield* sessionStore.update(updated);
      }),
    };
  });

/**
 * Tag for SessionService service
 *
 * Session manager service
 */
export class SessionService extends Context.Service<
  SessionService,
  {
    /**
     * Create a new session for a user. Answers the stored record (its `id`
     * the digest of the token) and the raw `token`, the credential to hand
     * the client in the session cookie (or, in bearer mode, the
     * `set-auth-token` header). The token is never the record's id.
     */
    readonly createSession: (
      userId: string,
      attributes?: Types.Attributes,
    ) => Effect.Effect<Types.IssuedSession, Errors.AuthError | HookError>;

    /**
     * Validate the session a raw token names and return it with the user. The
     * session answers under its stored id (the token's digest), never the
     * token. `beforeValidateSession` observes the stored id, never the token,
     * and can only deny: its return value is not read back. Fails with
     * `UserBannedError` when the user is banned or SCIM-deactivated, with no
     * plugin needed.
     *
     * Another implementation may replace the credential as it reads it and
     * answer the new one in `reissued` (see `Types.ValidatedSession`); this
     * one never does.
     */
    readonly validateSession: (
      token: string,
    ) => Effect.Effect<
      Types.ValidatedSession,
      | Errors.SessionNotFoundError
      | Errors.SessionExpiredError
      | Errors.UserNotFoundError
      | Errors.UserBannedError
      | HookError
    >;

    /**
     * Invalidate the session a raw token names. The sign-out hooks run and
     * observe the stored id, never the token; `beforeSignOut`
     * can deny the sign-out but not redirect it, since its return value is
     * not read back.
     */
    readonly invalidateSession: (
      token: string,
    ) => Effect.Effect<void, Errors.AuthError | HookError>;

    /**
     * Invalidate all sessions for a user
     */
    readonly invalidateUserSessions: (userId: string) => Effect.Effect<void, Errors.AuthError>;

    /**
     * List a user's sessions that have not yet expired.
     */
    readonly listSessions: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Types.Session>, Errors.AuthError>;

    /**
     * Revoke one of a user's sessions by its stored id (the hash of its token,
     * as `listSessions` reports it), so a client can revoke a session it can
     * see but whose token it never held. Returns `false`, deleting nothing,
     * when the user holds no session with that id. Like
     * `revokeOtherSessions`, it runs no sign-out hook.
     */
    readonly revokeSessionById: (
      userId: string,
      storedSessionId: string,
    ) => Effect.Effect<boolean, Errors.AuthError>;

    /**
     * Invalidate every session for a user except the one with the given
     * stored id (e.g. keep the current device signed in while revoking all
     * others). Pass `session.id` as `validateSession` or `createSession`
     * answers it, the digest, not the token.
     */
    readonly revokeOtherSessions: (
      userId: string,
      keepSessionId: string,
    ) => Effect.Effect<void, Errors.AuthError>;

    /**
     * Merge `attributes` into the stored attributes of the session with the
     * given stored id (e.g. record the `activeOrganizationId`). Existing keys
     * are overwritten; others are kept. Returns the updated session.
     */
    readonly setSessionAttributes: (
      storedSessionId: string,
      attributes: Types.Attributes,
    ) => Effect.Effect<Types.Session, Errors.SessionNotFoundError | Errors.AuthError>;
  }
>()("@effect-auth/SessionService") {
  static readonly make = make;
  static readonly layer = (config: Types.SessionConfig) =>
    Layer.effect(SessionService, make(config)).pipe(Layer.provide(PlatformCrypto.layer));
}
