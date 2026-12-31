/**
 * A {@link RateLimiter} over `effect/persistence`'s `RateLimiter`, in memory or
 * on Redis for several instances. A rule's `blockDuration` is a second fixed
 * window: the key's own window is stored under `window:<key>` and its block
 * under `blocked:<key>`, so no application key can name another's block. `resetLimit` is a no-op.
 *
 * @example In memory
 * ```ts
 * import assert from "node:assert/strict"
 * import { Effect, Layer, Result } from "effect"
 * import { RateLimiter as PersistenceRateLimiter } from "effect/persistence"
 * import { RateLimiter } from "@thomasfosterau/effect-auth/RateLimit"
 * import { rateLimiterPersistenceLayer } from "@thomasfosterau/effect-auth/RateLimitPersistence"
 *
 * const RateLimiterLive = rateLimiterPersistenceLayer.pipe(
 *   Layer.provide(PersistenceRateLimiter.layer),
 *   Layer.provide(PersistenceRateLimiter.layerStoreMemory),
 * )
 *
 * // The facade keeps the RateLimiter contract: two attempts pass, the third is refused.
 * const limit = { maxRequests: 2, window: "1 minute" } as const
 *
 * const program = Effect.gen(function* () {
 *   const limiter = yield* RateLimiter
 *   yield* limiter.consumeToken("login:ada", limit)
 *   yield* limiter.consumeToken("login:ada", limit)
 *   const refused = yield* Effect.result(limiter.consumeToken("login:ada", limit))
 *   assert.ok(Result.isFailure(refused))
 * }).pipe(Effect.provide(RateLimiterLive))
 *
 * await Effect.runPromise(program)
 * ```
 *
 * @example On Redis, for several instances
 * ```ts
 * import { Layer } from "effect"
 * import { RateLimiter as PersistenceRateLimiter, Redis } from "effect/persistence"
 * import { rateLimiterPersistenceLayer } from "@thomasfosterau/effect-auth/RateLimitPersistence"
 *
 * // The app's Redis client layer (for example, a node-redis adapter) is supplied
 * // by the app. Building this layer connects to Redis, so it is composed here and
 * // not run.
 * export const makeRateLimiterRedis = (redisLayer: Layer.Layer<Redis.Redis>) =>
 *   rateLimiterPersistenceLayer.pipe(
 *     Layer.provide(PersistenceRateLimiter.layer),
 *     Layer.provide(PersistenceRateLimiter.layerStoreRedis()),
 *     Layer.provide(redisLayer),
 *   )
 * ```
 *
 * @module rate-limit-persistence
 */
import * as Option from "effect/Option";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Predicate from "effect/Predicate";
import { RateLimiter as PersistenceRateLimiter } from "effect/persistence";
import { AuthError, RateLimitError } from "./Errors.ts";
import {
  RATE_LIMIT_EXCEEDED_MESSAGE,
  RateLimiter,
  type RateLimitConfig,
  type TokenBucketConfig,
  blockMillis,
  refillIntervalMillis,
} from "./RateLimit.ts";

/** Map the persistence limiter's error onto effect-auth's error channel. */
const toError = (error: PersistenceRateLimiter.RateLimiterError): RateLimitError | AuthError => {
  const reason = error.reason;
  if (Predicate.isTagged(reason, "RateLimitExceeded")) {
    return new RateLimitError({
      message: RATE_LIMIT_EXCEEDED_MESSAGE,
      key: reason.key,
      retryAfter: reason.retryAfter,
    });
  }
  return new AuthError({ message: reason.message });
};

const consumeOptions = (key: string, config: RateLimitConfig) =>
  ({
    key: `window:${key}`,
    limit: config.maxRequests,
    window: Duration.fromInputUnsafe(config.window),
    algorithm: "fixed-window",
  }) as const;

/**
 * A block is a second fixed window beside the key's: one admission of
 * `blockDuration`, opened when the key's window is exceeded and read with
 * a zero-token consume, so it lasts its own duration however the key's
 * window turns over.
 */
const blockOptions = (key: string, blockDurationMs: number) =>
  ({
    key: `blocked:${key}`,
    limit: 1,
    window: Duration.millis(blockDurationMs),
    algorithm: "fixed-window",
  }) as const;

/** The block duration a rule carries, or `None` when it sets none. */
const blockDuration = (config: RateLimitConfig): Option.Option<number> => {
  const millis = blockMillis(config);
  return millis > 0 ? Option.some(millis) : Option.none();
};

const exceeded = (key: string, retryAfter: Duration.Duration): RateLimitError =>
  new RateLimitError({ message: RATE_LIMIT_EXCEEDED_MESSAGE, key, retryAfter });

/**
 * Build the facade over the persistence limiter. The persistence `RateLimiter`
 * service is captured here so the returned methods keep the interface's
 * (`RateLimitStoreTag`) requirement satisfiable without touching the legacy
 * store.
 *
 * A rule's `blockDuration` is applied: once a key exceeds its window it is
 * refused for the whole block, even after its window has reset.
 */
export const rateLimiterPersistence: Effect.Effect<
  typeof RateLimiter.Service,
  never,
  PersistenceRateLimiter.RateLimiter
> = PersistenceRateLimiter.RateLimiter.useSync((limiter) => {
  /** The time left on the key's block, or `None` when it is not blocked. */
  const blockedFor = (
    key: string,
    config: RateLimitConfig,
  ): Effect.Effect<Option.Option<Duration.Duration>, AuthError | RateLimitError> => {
    const duration = blockDuration(config);
    if (Option.isNone(duration)) return Effect.succeedNone;
    return limiter.consume({ ...blockOptions(key, duration.value), tokens: 0 }).pipe(
      Effect.map((result) =>
        result.remaining <= 0 ? Option.some(result.resetAfter) : Option.none(),
      ),
      Effect.mapError(toError),
    );
  };

  /** Open the key's block, when its rule sets one, and answer the refusal. */
  const refuse = (
    key: string,
    config: RateLimitConfig,
    retryAfter: Duration.Duration,
  ): Effect.Effect<never, AuthError | RateLimitError> => {
    const blockFor = blockDuration(config);
    if (Option.isNone(blockFor)) return Effect.fail(exceeded(key, retryAfter));
    const duration = blockFor.value;
    return limiter.consume({ ...blockOptions(key, duration), onExceeded: "fail" }).pipe(
      Effect.mapError(toError),
      // A block already open stands; the refusal is the same either way.
      Effect.catchTag("RateLimitError", () => Effect.void),
      Effect.andThen(Effect.fail(exceeded(key, Duration.millis(duration)))),
    );
  };

  const impl: typeof RateLimiter.Service = {
    consumeToken: (key, config) =>
      Effect.gen(function* () {
        const blocked = yield* blockedFor(key, config);
        if (Option.isSome(blocked)) return yield* exceeded(key, blocked.value);
        return yield* limiter.consume({ ...consumeOptions(key, config), onExceeded: "fail" }).pipe(
          Effect.mapError(toError),
          Effect.asVoid,
          Effect.catchTag("RateLimitError", (error) =>
            refuse(key, config, error.retryAfter ?? Duration.fromInputUnsafe(config.window)),
          ),
        );
      }),

    checkLimit: (key, config) =>
      Effect.gen(function* () {
        const blocked = yield* blockedFor(key, config);
        if (Option.isSome(blocked)) return yield* exceeded(key, blocked.value);
        const result = yield* limiter
          .consume({ ...consumeOptions(key, config), tokens: 0 })
          .pipe(Effect.mapError(toError));

        return result.remaining > 0;
      }),

    // The persistence backend exposes no explicit reset: window and block
    // entries expire on their own, so an early reset is a no-op here. (The
    // account-lockout plugin keeps its own store and its own reset, so this
    // does not affect that flow.)
    resetLimit: () => Effect.void,

    getRemainingTokens: (key, config) =>
      Effect.gen(function* () {
        const blocked = yield* blockedFor(key, config);
        if (Option.isSome(blocked)) return 0;
        const result = yield* limiter.consume({ ...consumeOptions(key, config), tokens: 0 });

        return result.remaining;
      }).pipe(Effect.orElseSucceed(() => 0)),

    // The backend's token bucket refills continuously at `capacity` tokens a
    // `capacity * refillInterval` window: one token an interval, as the
    // core's whole-interval refill, without the rounding.
    takeToken: (key: string, config: TokenBucketConfig) =>
      limiter
        .consume({
          key: `${key}:bucket`,
          limit: config.capacity,
          window: Duration.millis(config.capacity * refillIntervalMillis(config)),
          algorithm: "token-bucket",
          onExceeded: "fail",
        })
        .pipe(Effect.mapError(toError), Effect.asVoid),
  };

  return impl;
});

/**
 * A `Layer<RateLimiterTag, never, PersistenceRateLimiter.RateLimiter>`. Provide
 * `PersistenceRateLimiter.layer` plus a store (`layerStoreMemory` or a Redis
 * store) to obtain a runnable limiter (the module examples show both).
 */
export const rateLimiterPersistenceLayer = Layer.effect(RateLimiter, rateLimiterPersistence);
