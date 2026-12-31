import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import * as Order from "effect/Order";
import * as Record from "effect/Record";
import type * as Types from "./Types.ts";
import * as Errors from "./Errors.ts";

/**
 * The columns a sliding refresh moves: {@link SessionStore}'s `touch`.
 */
export interface SessionTouch {
  /** The refresh's own time, also the instant the session must outlive. */
  readonly lastActivityAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

/**
 * The cap {@link SessionStore}'s `createWithinLimit` holds a user to: of the
 * user's sessions that `counts` picks and that have not expired at `now`, at
 * most `max` may exist once the new one is stored.
 *
 * @since 0.13.0
 * @category models
 */
export interface SessionLimit {
  readonly max: number;
  /** `"evictOldest"` deletes the oldest counted sessions to make room; `"refuse"` stores nothing. */
  readonly policy: "evictOldest" | "refuse";
  /** Whether a held session counts against the cap (the new session's own pool). */
  readonly counts: (session: Types.Session) => boolean;
  readonly now: DateTime.Utc;
}

/**
 * What {@link SessionStore}'s `createWithinLimit` did: `Some` of the sessions
 * it deleted to store the new one (often none), or `None` when it refused and
 * wrote nothing.
 *
 * @since 0.13.0
 * @category models
 */
export type SessionLimitOutcome = Option.Option<ReadonlyArray<Types.Session>>;

/**
 * The attributes {@link SessionStore}'s `setAttributes` writes: `set` is
 * merged into the stored bag, every other key kept as it is stored.
 *
 * @since 0.21.0
 * @category models
 */
export interface SessionAttributesUpdate {
  readonly set: Types.Attributes;
  /** Write nothing when the stored bag already holds this key. */
  readonly unlessPresent?: string;
}

/**
 * {@link SessionStore}'s `setAttributes` as a pure function over the stored
 * session: the session after the write, or `None` when `unlessPresent` holds
 * the write back.
 *
 * @since 0.21.0
 * @category utils
 */
export const applySessionAttributes = (
  session: Types.Session,
  update: SessionAttributesUpdate,
): Option.Option<Types.Session> =>
  update.unlessPresent !== undefined && Record.has(session.attributes, update.unlessPresent)
    ? Option.none()
    : Option.some({ ...session, attributes: { ...session.attributes, ...update.set } });

const oldestFirst: Order.Order<Types.Session> = Order.combine(
  Order.mapInput(DateTime.Order, (session: Types.Session) => session.createdAt),
  Order.mapInput(Order.String, (session: Types.Session) => session.id),
);

/**
 * `createWithinLimit`'s decision as a pure function over the user's `held`
 * sessions: refused (`None`), or created after evicting the oldest counted live
 * sessions (by `createdAt`, then id) past `max - 1`.
 *
 * @since 0.13.0
 * @category utils
 */
export const planSessionLimit = (
  held: ReadonlyArray<Types.Session>,
  limit: SessionLimit,
): SessionLimitOutcome => {
  const live = Array.sort(
    held.filter(
      (session) =>
        DateTime.isGreaterThanOrEqualTo(session.expiresAt, limit.now) && limit.counts(session),
    ),
    oldestFirst,
  );
  const excess = live.length - (limit.max - 1);
  if (excess <= 0) return Option.some([]);
  return limit.policy === "refuse" ? Option.none() : Option.some(live.slice(0, excess));
};

/**
 * Tag for SessionStore service
 *
 * Session store interface for managing session persistence.
 *
 * **All `session.id` values and `sessionId` parameters at this layer are
 * SHA-256 hex digests** (produced by `hashToken` from `effect-auth`). The raw
 * bearer token is never persisted; only its hash is stored so that a stolen
 * database cannot be used to replay sessions.
 *
 * Users should implement this interface with their preferred storage backend
 * (e.g., Redis, PostgreSQL, MongoDB, etc.)
 */
export class SessionStore extends Context.Service<
  SessionStore,
  {
    /**
     * Create a new session. `session.id` must be the SHA-256 hash of the raw
     * bearer token.
     */
    readonly create: (session: Types.Session) => Effect.Effect<Types.Session, Errors.AuthError>;

    /**
     * Create `session` within `limit` as one atomic step per user: read the
     * user's sessions, decide with {@link planSessionLimit}, delete the
     * sessions it evicts and store the new one, so two concurrent sign-ins
     * cannot both slip under the cap. Optional: `SessionService` needs it
     * only when `maxSessionsPerUser` is set, and its layer dies without it.
     */
    readonly createWithinLimit?: (
      session: Types.Session,
      limit: SessionLimit,
    ) => Effect.Effect<SessionLimitOutcome, Errors.AuthError>;

    /**
     * Get a session by its token hash, or `None` when no such session exists.
     */
    readonly get: (
      sessionId: string,
    ) => Effect.Effect<Option.Option<Types.Session>, Errors.AuthError>;

    /**
     * Write `expiresAt`, `lastActivityAt` and `attributes` of the stored
     * session with `session.id`. It must never create a session: when none
     * has that id (signed out or revoked since the caller read it), write
     * nothing, so a revoked session is never brought back. An `UPDATE …
     * WHERE id`, never an upsert or a bare `set`. No service writes a session
     * it read back through this: it would undo whatever landed in between.
     */
    readonly update: (session: Types.Session) => Effect.Effect<Types.Session, Errors.AuthError>;

    /**
     * Merge the named attributes into the stored session's bag, as it is when
     * the write lands, and write nothing else: a key another writer changed
     * meanwhile keeps that writer's value, and `expiresAt` and
     * `lastActivityAt` stay as a concurrent `touch` left them. With
     * `unlessPresent`, only while the bag does not hold that key, decided in
     * the same step. Returns the session as stored afterwards, or `None` when
     * nothing was written (no such session, or `unlessPresent` held it back);
     * it never creates a session. A store that keeps the bag in one column
     * re-reads and retries when the bag changed under it (a compare-and-set).
     * {@link applySessionAttributes} is the contract as a pure function.
     *
     * @since 0.21.0
     */
    readonly setAttributes: (
      sessionId: string,
      update: SessionAttributesUpdate,
    ) => Effect.Effect<Option.Option<Types.Session>, Errors.AuthError>;

    /**
     * Slide a session's expiry in one atomic step: set `lastActivityAt` and
     * `expiresAt`, and nothing else, on the session with this id whose
     * `expiresAt` is not before `touch.lastActivityAt`. Returns the session as
     * stored afterwards, or `None` when no session matched (revoked or expired
     * meanwhile). It never creates a session, and never writes `attributes`, so
     * a concurrent `update` is not undone by a stale read.
     */
    readonly touch: (
      sessionId: string,
      touch: SessionTouch,
    ) => Effect.Effect<Option.Option<Types.Session>, Errors.AuthError>;

    /**
     * Delete a session
     */
    readonly delete: (sessionId: string) => Effect.Effect<void, Errors.AuthError>;

    /**
     * Delete all sessions for a user
     */
    readonly deleteByUserId: (userId: string) => Effect.Effect<void, Errors.AuthError>;

    /**
     * List all sessions for a user
     */
    readonly listByUserId: (
      userId: string,
    ) => Effect.Effect<ReadonlyArray<Types.Session>, Errors.AuthError>;
  }
>()("@effect-auth/SessionStore") {}

/**
 * A session and its user read together: what {@link SessionUserReader}
 * answers. `user` is `None` when no user has the session's `userId`.
 *
 * @since 0.16.0
 * @category models
 */
export interface SessionWithUser {
  readonly session: Types.Session;
  readonly user: Option.Option<Types.User>;
}

/**
 * An optional joined read of a session and its user in one round trip (a
 * `LEFT JOIN` in `./sql`'s `SessionUserReaderLayer`).
 * When it is provided, `SessionService.validateSession` reads the session
 * with its user through it and skips the separate `UserStore.get`; every
 * check runs as before, in the same order.
 *
 * It is never part of a default layer: an application that overrides
 * `UserStore` (a decorator, another backend) on top of a store layer would
 * have that override bypassed by a join. Provide it only where `UserStore`
 * reads the same rows.
 *
 * @since 0.16.0
 * @category services
 */
export class SessionUserReader extends Context.Service<
  SessionUserReader,
  {
    /**
     * The session with this token hash and its user, or `None` when no such
     * session exists.
     */
    readonly get: (
      sessionId: string,
    ) => Effect.Effect<Option.Option<SessionWithUser>, Errors.AuthError>;
  }
>()("@effect-auth/SessionUserReader") {}
