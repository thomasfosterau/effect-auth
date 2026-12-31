/**
 * Rate limiting types for effect-auth
 */

import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { RateLimitError, type AuthError } from "./Errors.ts";
import * as Obs from "./Observability.ts";

/**
 * Rate limit configuration: at most `maxRequests` in a fixed `window`, then,
 * when `blockDuration` is set, a block that long. A number is milliseconds,
 * as `Duration.Input` reads it (`"15 minutes"` says the same as `900_000`).
 */
export interface RateLimitConfig {
  readonly maxRequests: number;
  readonly window: Duration.Input;
  readonly blockDuration?: Duration.Input;
}

/**
 * `config.window` in milliseconds.
 *
 * @since 0.13.0
 */
export const windowMillis = (config: RateLimitConfig): number => Duration.toMillis(config.window);

/**
 * `config.blockDuration` in milliseconds, `0` when there is none.
 *
 * @since 0.13.0
 */
export const blockMillis = (config: RateLimitConfig): number =>
  config.blockDuration === undefined ? 0 : Duration.toMillis(config.blockDuration);

/**
 * Rate limit entry
 */
export interface RateLimitEntry {
  readonly key: string;
  readonly count: number;
  readonly resetAt: number;
  readonly blockedUntil?: number;
}

/**
 * A token bucket: `capacity` tokens, one added every `refillInterval` (a
 * number is milliseconds)
 * until it is full again. Each attempt takes one; an attempt that finds none
 * is refused, and nothing piles up for later. Unlike a fixed window with a
 * block, a caller who keeps trying gets one attempt per interval, never a
 * lockout.
 *
 * @since 0.13.0
 */
export interface TokenBucketConfig {
  readonly capacity: number;
  readonly refillInterval: Duration.Input;
}

/**
 * `config.refillInterval` in milliseconds, as a {@link RateLimitStore} reads it.
 *
 * @since 0.13.0
 */
export const refillIntervalMillis = (config: TokenBucketConfig): number =>
  Duration.toMillis(config.refillInterval);

/**
 * A bucket as stored: its tokens as of `refilledAt` (epoch milliseconds),
 * the last instant a token was added, or the bucket was found full.
 *
 * @since 0.13.0
 */
export interface TokenBucketState {
  readonly tokens: number;
  readonly refilledAt: number;
}

/**
 * The outcome of taking a token: whether one was granted, and the bucket as
 * it stands afterwards.
 *
 * @since 0.13.0
 */
export interface TokenTake {
  readonly granted: boolean;
  readonly state: TokenBucketState;
}

/**
 * Take one token from `bucket` (`None` is a full bucket) at `now`: the
 * contract {@link RateLimitStore}'s `takeToken` implements, as a pure
 * function. Whole intervals since `refilledAt` are added first, up to
 * `capacity`; `refilledAt` moves on by those intervals, or to `now` when the
 * bucket is full.
 *
 * @since 0.13.0
 */
export const takeFromBucket = (
  bucket: Option.Option<TokenBucketState>,
  config: TokenBucketConfig,
  now: number,
): TokenTake => {
  const { capacity } = config;
  const refillIntervalMs = refillIntervalMillis(config);
  const current = Option.getOrElse(bucket, () => ({ tokens: capacity, refilledAt: now }));
  const refills = Math.max(0, Math.floor((now - current.refilledAt) / refillIntervalMs));
  const available = Math.min(capacity, current.tokens + refills);
  const refilledAt = available >= capacity ? now : current.refilledAt + refills * refillIntervalMs;
  return available >= 1
    ? { granted: true, state: { tokens: available - 1, refilledAt } }
    : { granted: false, state: { tokens: 0, refilledAt } };
};

/**
 * When `state` is full again (epoch milliseconds): a bucket that has been
 * full since then is the same as no bucket, so a store may forget it.
 *
 * @since 0.13.0
 */
export const bucketFullAt = (state: TokenBucketState, config: TokenBucketConfig): number =>
  state.refilledAt + Math.max(0, config.capacity - state.tokens) * refillIntervalMillis(config);

/**
 * Rate limiting implementation
 *
 * Provides fixed-window counter-based rate limiting with configurable
 * block durations.
 *
 * @module rate-limit
 */

/**
 * Storage interface for rate limiting
 *
 * Rate limit store context tag
 */
export class RateLimitStore extends Context.Service<
  RateLimitStore,
  {
    readonly get: (key: string) => Effect.Effect<Option.Option<RateLimitEntry>, AuthError>;
    readonly set: (
      key: string,
      entry: RateLimitEntry,
      ttl: number,
    ) => Effect.Effect<void, AuthError>;
    /**
     * Count one request against `key` and return the new count, in one atomic
     * step: when `key` has no entry, or its window has expired (`resetAt` is
     * not after now), start a new window with a count of 1 and a `resetAt`
     * `ttl` seconds from now; otherwise add 1 to the open window's count.
     * `RateLimiter.consumeToken` decides from the count this returns, so an
     * increment that two concurrent callers can interleave lets them
     * overshoot the limit.
     */
    readonly increment: (key: string, ttl: number) => Effect.Effect<number, AuthError>;
    /**
     * Optional: `increment` with the block check folded into the same
     * atomic step, so an allowed request costs one round trip. When the
     * entry is blocked at `now` (`blockedUntil` after `now`), leave it
     * unchanged; otherwise count as `increment` does (a new or expired
     * window starts at 1 with a `resetAt` `ttl` seconds from `now` and no
     * block). Return the entry as it stands afterwards.
     * `RateLimiter.consumeToken` uses it when present, and otherwise reads
     * the block and then increments.
     *
     * @since 0.16.0
     */
    readonly incrementUnlessBlocked?: (
      key: string,
      ttl: number,
      now: number,
    ) => Effect.Effect<RateLimitEntry, AuthError>;
    readonly delete: (key: string) => Effect.Effect<void, AuthError>;
    /**
     * Take one token from the bucket `key` at `now`, in one atomic step, as
     * {@link takeFromBucket} does over the stored state (no state is a full
     * bucket), store the bucket it answers and return the take. Concurrent
     * calls must each see the other's take, or a burst would be granted more
     * than `capacity`. A bucket lives apart from the fixed-window entry of
     * the same `key`.
     *
     * @since 0.13.0
     */
    readonly takeToken: (
      key: string,
      config: TokenBucketConfig,
      now: number,
    ) => Effect.Effect<TokenTake, AuthError>;
  }
>()("@effect-auth/RateLimitStore") {}

/**
 * Rate limiter service
 */
export class RateLimiter extends Context.Service<
  RateLimiter,
  {
    readonly checkLimit: (
      key: string,
      config: RateLimitConfig,
    ) => Effect.Effect<boolean, RateLimitError | AuthError>;

    readonly consumeToken: (
      key: string,
      config: RateLimitConfig,
    ) => Effect.Effect<void, RateLimitError | AuthError>;

    readonly resetLimit: (key: string) => Effect.Effect<void, AuthError>;

    readonly getRemainingTokens: (
      key: string,
      config: RateLimitConfig,
    ) => Effect.Effect<number, AuthError>;

    /**
     * Take one token from the token bucket `key`, or fail with
     * `RateLimitError` whose `retryAfter` is the wait for the next token.
     *
     * @since 0.13.0
     */
    readonly takeToken: (
      key: string,
      config: TokenBucketConfig,
    ) => Effect.Effect<void, RateLimitError | AuthError>;
  }
>()("@effect-auth/RateLimiter") {
  /**
   * Construct a Layer providing this service.
   */
  static readonly layer = () => Layer.effect(RateLimiter, make);
}

/**
 * Record a rate-limit hit, labelled by the key's prefix, when `self` fails
 * with `RateLimitError`.
 */
const recordRateLimitHit =
  (key: string) =>
  <A, E, R>(self: Effect.Effect<A, E, R>): Effect.Effect<A, E, R> =>
    self.pipe(
      Effect.tapError((entry) =>
        Predicate.isTagged(entry, "RateLimitError")
          ? Obs.recordRateLimitHit(key.split(":")[0] ?? key)
          : Effect.void,
      ),
    );

/** The time from `now` until `until` (both epoch milliseconds), never negative. */
/**
 * The message of every `RateLimitError` a limiter raises. It is the same for
 * every key, so an HTTP answer that forwards it names no internal key, client
 * address or device user code; the key stays on the error's `key`.
 *
 * @since 0.9.0
 */
export const RATE_LIMIT_EXCEEDED_MESSAGE = "Rate limit exceeded";

const retryAfter = (until: number, now: number): Duration.Duration =>
  Duration.millis(Math.max(0, until - now));

/** The end of a block still in force at `now`, if the entry has one. */
const activeBlock = (entry: Option.Option<RateLimitEntry>, now: number) =>
  Option.flatMap(entry, (found) =>
    Option.filter(Option.fromUndefinedOr(found.blockedUntil), (until) => now < until),
  );

/**
 * Create a rate limiter service
 */
export const make: Effect.Effect<typeof RateLimiter.Service, never, RateLimitStore> =
  RateLimitStore.useSync((store) => ({
    checkLimit: Effect.fn("RateLimiter.checkLimit")((key: string, config: RateLimitConfig) =>
      Effect.gen(function* () {
        const stored = yield* store.get(key);

        const now = yield* Clock.currentTimeMillis;

        // Check if blocked
        const blockedUntil = activeBlock(stored, now);
        if (Option.isSome(blockedUntil)) {
          return yield* new RateLimitError({
            message: RATE_LIMIT_EXCEEDED_MESSAGE,
            key,
            retryAfter: retryAfter(blockedUntil.value, now),
          });
        }

        // Check if window expired
        if (Option.isNone(stored) || now >= stored.value.resetAt) {
          // Window expired or no entry, allow request
          return true;
        }
        const entry = stored.value;

        // Check if limit exceeded
        if (entry.count >= config.maxRequests) {
          // Block if configured
          const blockMs = blockMillis(config);
          if (blockMs > 0) {
            const blockedEntry: RateLimitEntry = {
              ...entry,
              blockedUntil: now + blockMs,
            };
            yield* store.set(key, blockedEntry, Math.ceil(blockMs / 1000));
          }

          // The refusal that starts a block names its end, as every
          // refusal after it does.
          return yield* new RateLimitError({
            message: RATE_LIMIT_EXCEEDED_MESSAGE,
            key,
            retryAfter: retryAfter(Math.max(entry.resetAt, now + blockMs), now),
          });
        }

        return true;
      }).pipe(recordRateLimitHit(key)),
    ),

    consumeToken: Effect.fn("RateLimiter.consumeToken")((key: string, config: RateLimitConfig) =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis;
        const windowMs = windowMillis(config);
        const ttl = Math.ceil(windowMs / 1000);
        const blockMs = blockMillis(config);
        const refuse = (until: number) =>
          new RateLimitError({
            message: RATE_LIMIT_EXCEEDED_MESSAGE,
            key,
            retryAfter: retryAfter(until, now),
          });

        // Count first, then decide from the count the store returns: the
        // increment is the one step a concurrent request cannot interleave
        // with. A block outlives the window it was set in, so it is checked
        // before the window is: in the same step when the store can, else by
        // a read first.
        const incrementUnlessBlocked = store.incrementUnlessBlocked;
        const { count, resetAt } = yield* incrementUnlessBlocked === undefined
          ? Effect.gen(function* () {
              const blockedUntil = activeBlock(yield* store.get(key), now);
              if (Option.isSome(blockedUntil)) return yield* refuse(blockedUntil.value);
              const counted = yield* store.increment(key, ttl);

              return { count: counted, resetAt: Option.none<number>() };
            })
          : Effect.gen(function* () {
              const entry = yield* incrementUnlessBlocked(key, ttl, now);
              const blockedUntil = activeBlock(Option.some(entry), now);
              if (Option.isSome(blockedUntil)) return yield* refuse(blockedUntil.value);

              return { count: entry.count, resetAt: Option.some(entry.resetAt) };
            });
        if (count <= config.maxRequests) return yield* Effect.void;

        const windowEnd = Option.isSome(resetAt)
          ? resetAt.value
          : Option.match(yield* store.get(key), {
              onNone: () => now + windowMs,
              onSome: (entry) => entry.resetAt,
            });

        // Apply block if configured
        if (blockMs > 0) {
          const blockedEntry: RateLimitEntry = {
            key,
            count,
            resetAt: windowEnd,
            blockedUntil: now + blockMs,
          };
          yield* store.set(key, blockedEntry, Math.ceil(blockMs / 1000));
        }

        // The refusal that starts a block names its end, as every refusal
        // after it does.
        return yield* refuse(Math.max(windowEnd, now + blockMs));
      }).pipe(recordRateLimitHit(key)),
    ),

    resetLimit: Effect.fn("RateLimiter.resetLimit")(function* (key: string) {
      yield* store.delete(key);
    }),

    getRemainingTokens: Effect.fn("RateLimiter.getRemainingTokens")(function* (
      key: string,
      config: RateLimitConfig,
    ) {
      const entry = yield* store.get(key);

      if (Option.isNone(entry) || (yield* Clock.currentTimeMillis) >= entry.value.resetAt) {
        return config.maxRequests;
      }

      return Math.max(0, config.maxRequests - entry.value.count);
    }),

    takeToken: Effect.fn("RateLimiter.takeToken")((key: string, config: TokenBucketConfig) =>
      Effect.gen(function* () {
        const now = yield* Clock.currentTimeMillis;
        const take = yield* store.takeToken(key, config, now);
        return yield* take.granted
          ? Effect.void
          : Effect.fail(
              new RateLimitError({
                message: RATE_LIMIT_EXCEEDED_MESSAGE,
                key,
                retryAfter: retryAfter(take.state.refilledAt + refillIntervalMillis(config), now),
              }),
            );
      }).pipe(recordRateLimitHit(key)),
    ),
  }));

/**
 * Common rate limit configurations
 */
export const RateLimitPresets = {
  /**
   * Login attempts: 5 per 15 minutes
   */
  login: {
    maxRequests: 5,
    window: "15 minutes",
    blockDuration: "30 minutes",
  } satisfies RateLimitConfig,

  /**
   * Password reset: 3 per hour
   */
  passwordReset: {
    maxRequests: 3,
    window: "1 hour",
    blockDuration: "2 hours",
  } satisfies RateLimitConfig,

  /**
   * Email verification: 3 per 10 minutes
   */
  emailVerification: {
    maxRequests: 3,
    window: "10 minutes",
    blockDuration: "30 minutes",
  } satisfies RateLimitConfig,

  /**
   * Registration: 3 per hour per IP
   */
  registration: {
    maxRequests: 3,
    window: "1 hour",
    blockDuration: "24 hours",
  } satisfies RateLimitConfig,

  /**
   * OAuth: 10 per 5 minutes
   */
  oauth: {
    maxRequests: 10,
    window: "5 minutes",
    blockDuration: "15 minutes",
  } satisfies RateLimitConfig,

  /**
   * TOTP verification: 5 per 5 minutes
   */
  totpVerification: {
    maxRequests: 5,
    window: "5 minutes",
    blockDuration: "30 minutes",
  } satisfies RateLimitConfig,
} as const;
