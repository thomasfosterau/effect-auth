import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as TestClock from "effect/testing/TestClock";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Option from "effect/Option";
import {
  make,
  RATE_LIMIT_EXCEEDED_MESSAGE,
  type RateLimitConfig,
  type RateLimitEntry,
  RateLimitStore,
} from "./RateLimit.ts";
import { RateLimitError } from "./Errors.ts";
import { memoryRateLimitStore } from "./testing/MemoryStores.ts";
import { atTestEpoch } from "./testing/TestEpoch.ts";

/**
 * A `RateLimitStore` over a plain map, seeded with `entries`. Every operation
 * yields to the scheduler before it touches the map, so concurrent callers
 * interleave between operations; each operation itself is atomic, as a
 * single-statement SQL upsert or a Durable Object's input gate makes it.
 */
const makeStore = (...entries: ReadonlyArray<RateLimitEntry>) => {
  const stored = MutableHashMap.fromIterable<string, RateLimitEntry>(
    entries.map((entry) => [entry.key, entry]),
  );
  const layer = Layer.succeed(RateLimitStore)({
    get: (key) =>
      Effect.andThen(
        Effect.yieldNow,
        Effect.sync(() => MutableHashMap.get(stored, key)),
      ),
    set: (key, entry) =>
      Effect.andThen(
        Effect.yieldNow,
        Effect.sync(() => {
          MutableHashMap.set(stored, key, entry);
        }),
      ),
    takeToken: memoryRateLimitStore().takeToken,
    increment: (key, ttlSeconds) =>
      Effect.andThen(
        Effect.yieldNow,
        Effect.flatMap(Clock.currentTimeMillis, (now) =>
          Effect.sync(() => {
            const entry = Option.getOrUndefined(MutableHashMap.get(stored, key));
            const next: RateLimitEntry =
              entry === undefined || now >= entry.resetAt
                ? { key, count: 1, resetAt: now + ttlSeconds * 1000 }
                : { ...entry, count: entry.count + 1 };
            MutableHashMap.set(stored, key, next);
            return next.count;
          }),
        ),
      ),
    delete: (key) =>
      Effect.sync(() => {
        MutableHashMap.remove(stored, key);
      }),
  });
  return { stored, layer };
};

const checkLimit = (layer: Layer.Layer<RateLimitStore>, key: string, config: RateLimitConfig) =>
  Effect.runPromise(
    Effect.flatMap(make, (limiter) => limiter.checkLimit(key, config)).pipe(Effect.provide(layer)),
  );

const refusal = (layer: Layer.Layer<RateLimitStore>, key: string, config: RateLimitConfig) =>
  Effect.flatMap(make, (limiter) => Effect.flip(limiter.checkLimit(key, config))).pipe(
    Effect.provide(layer),
  );

const config = { maxRequests: 2, window: 60_000 };
// Far in the future (2100-01-01), so the window is still open.
const OPEN_UNTIL = 4_102_444_800_000;

describe("RateLimiter.checkLimit", () => {
  it.effect("allows a key with no entry", () =>
    Effect.gen(function* () {
      const { layer } = makeStore();
      const result = yield* Effect.promise(() => checkLimit(layer, "fresh", config));
      expect(result).toBe(true);
    }),
  );

  it.effect("allows a key whose window has closed, however many requests it counted", () =>
    Effect.gen(function* () {
      const { layer } = makeStore({ key: "old", count: 99, resetAt: 1 });
      const result = yield* Effect.promise(() => checkLimit(layer, "old", config));
      expect(result).toBe(true);
    }),
  );

  it.effect("allows a key under its limit in an open window", () =>
    Effect.gen(function* () {
      const { layer } = makeStore({ key: "under", count: 1, resetAt: OPEN_UNTIL });
      const result = yield* Effect.promise(() => checkLimit(layer, "under", config));
      expect(result).toBe(true);
    }),
  );

  it.effect("refuses a blocked key until the block lifts", () =>
    Effect.gen(function* () {
      const { layer } = makeStore({
        key: "blocked",
        count: 0,
        resetAt: 1,
        blockedUntil: OPEN_UNTIL,
      });
      const error = yield* refusal(layer, "blocked", config);
      expect(error).toBeInstanceOf(RateLimitError);
      expect(error).toMatchObject({ key: "blocked" });
    }),
  );

  it.effect("refuses with a fixed message, so a forwarded answer names no key", () =>
    Effect.gen(function* () {
      const key = "ip:signin:203.0.113.7";
      const { layer } = makeStore({ key, count: 0, resetAt: 1, blockedUntil: OPEN_UNTIL });
      const error = yield* refusal(layer, key, config);
      expect(error).toMatchObject({ message: RATE_LIMIT_EXCEEDED_MESSAGE, key });
    }),
  );

  it.effect("refuses a key at its limit without blocking it when no block is configured", () =>
    Effect.gen(function* () {
      const entry: RateLimitEntry = { key: "full", count: 2, resetAt: OPEN_UNTIL };
      const { layer, stored } = makeStore(entry);
      const error = yield* refusal(layer, "full", config);
      expect(error).toBeInstanceOf(RateLimitError);
      expect(Option.getOrUndefined(MutableHashMap.get(stored, "full"))).toEqual(entry);
    }),
  );

  it.effect("blocks a key at its limit when a block duration is configured", () =>
    Effect.gen(function* () {
      const { layer, stored } = makeStore({ key: "full", count: 2, resetAt: OPEN_UNTIL });
      const error = yield* refusal(layer, "full", { ...config, blockDuration: 60_000 });
      expect(error).toBeInstanceOf(RateLimitError);
      expect(
        Option.getOrUndefined(MutableHashMap.get(stored, "full"))?.blockedUntil,
      ).toBeGreaterThan(0);
    }),
  );
});

const consume = (layer: Layer.Layer<RateLimitStore>, key: string, limit: RateLimitConfig) =>
  Effect.flatMap(make, (limiter) => limiter.consumeToken(key, limit)).pipe(Effect.provide(layer));

describe("RateLimiter.consumeToken", () => {
  it.effect("allows up to the limit in a window, then refuses", () =>
    Effect.gen(function* () {
      const { layer } = makeStore();
      const results = yield* Effect.forEach(
        [1, 2, 3],
        () => Effect.result(consume(layer, "seq", config)),
        {
          concurrency: 1,
        },
      );
      expect(results.map(Result.isSuccess)).toEqual([true, true, false]);
    }),
  );

  it.effect("allows only the limit when requests arrive concurrently", () =>
    Effect.gen(function* () {
      const { layer, stored } = makeStore();
      const limit = { maxRequests: 5, window: 60_000 };
      const results = yield* Effect.forEach(
        Array.from({ length: 50 }),
        () => Effect.result(consume(layer, "burst", limit)),
        {
          concurrency: "unbounded",
        },
      );
      expect(results.filter(Result.isSuccess)).toHaveLength(5);
      expect(Option.getOrUndefined(MutableHashMap.get(stored, "burst"))?.count).toBe(50);
    }),
  );

  it.effect("starts a new window once the old one has expired", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const { layer, stored } = makeStore({ key: "old", count: 99, resetAt: 1 });
      yield* consume(layer, "old", config);
      expect(Option.getOrUndefined(MutableHashMap.get(stored, "old"))?.count).toBe(1);
    }),
  );

  it.effect("refuses a blocked key even after its window has expired", () =>
    Effect.gen(function* () {
      const { layer } = makeStore({
        key: "blocked",
        count: 2,
        resetAt: 1,
        blockedUntil: OPEN_UNTIL,
      });
      const error = yield* Effect.flip(consume(layer, "blocked", config));
      expect(error).toBeInstanceOf(RateLimitError);
    }),
  );

  it.effect("blocks a key that goes over its limit when a block duration is configured", () =>
    Effect.gen(function* () {
      const { layer, stored } = makeStore({ key: "full", count: 2, resetAt: OPEN_UNTIL });
      const error = yield* Effect.flip(
        consume(layer, "full", { ...config, blockDuration: 60_000 }),
      );
      expect(error).toBeInstanceOf(RateLimitError);
      expect(
        Option.getOrUndefined(MutableHashMap.get(stored, "full"))?.blockedUntil,
      ).toBeGreaterThan(0);
    }),
  );

  it.effect("reports retryAfter as the Duration until the window resets", () =>
    Effect.gen(function* () {
      const { layer } = makeStore();
      const error = yield* Effect.gen(function* () {
        yield* TestClock.setTime(1_000_000);
        yield* consume(layer, "timed", { maxRequests: 1, window: 60_000 });
        yield* TestClock.adjust("15 seconds");
        return yield* Effect.flip(consume(layer, "timed", { maxRequests: 1, window: 60_000 }));
      }).pipe(Effect.provide(TestClock.layer()));
      expect(error).toBeInstanceOf(RateLimitError);
      const retryAfter = error instanceof RateLimitError ? error.retryAfter : undefined;
      expect(retryAfter && Duration.toMillis(retryAfter)).toBe(45_000);
    }),
  );

  it.effect("names the block's end on the refusal that starts it", () =>
    Effect.gen(function* () {
      const { layer } = makeStore();
      const limit = { maxRequests: 1, window: "15 minutes", blockDuration: "30 minutes" } as const;
      const error = yield* Effect.gen(function* () {
        yield* TestClock.setTime(1_000_000);
        yield* consume(layer, "blocking", limit);
        return yield* Effect.flip(consume(layer, "blocking", limit));
      }).pipe(Effect.provide(TestClock.layer()));
      const retryAfter = error instanceof RateLimitError ? error.retryAfter : undefined;
      expect(retryAfter && Duration.toMillis(retryAfter)).toBe(30 * 60_000);
    }),
  );
});

/** A memory rate-limit store holding `entries`, recording its `get` and `increment` calls. */
const layerWith = (...entries: ReadonlyArray<RateLimitEntry>) => {
  const stored = MutableHashMap.fromIterable<string, RateLimitEntry>(
    entries.map((entry) => [entry.key, entry]),
  );
  const base = memoryRateLimitStore(stored);
  const calls: Array<string> = [];
  const layer = Layer.succeed(RateLimitStore)({
    ...base,
    get: (key) =>
      Effect.andThen(
        Effect.sync(() => calls.push("get")),
        base.get(key),
      ),
    increment: (key, ttl) =>
      Effect.andThen(
        Effect.sync(() => calls.push("increment")),
        base.increment(key, ttl),
      ),
  });
  return { stored, calls, layer };
};

describe("RateLimiter.consumeToken over a store with incrementUnlessBlocked", () => {
  it.effect("allows a request in one store call", () =>
    Effect.gen(function* () {
      const { calls, layer } = layerWith();
      yield* consume(layer, "one", config);
      expect(calls).toEqual([]);
    }),
  );

  it.effect("refuses a blocked key without counting it", () =>
    Effect.gen(function* () {
      const entry: RateLimitEntry = {
        key: "blocked",
        count: 2,
        resetAt: 1,
        blockedUntil: OPEN_UNTIL,
      };
      const { stored, layer } = layerWith(entry);
      const error = yield* Effect.flip(consume(layer, "blocked", config));
      expect(error).toBeInstanceOf(RateLimitError);
      expect(Option.getOrUndefined(MutableHashMap.get(stored, "blocked"))).toEqual(entry);
    }),
  );

  it.effect("allows the limit, then blocks and names the block's end", () =>
    Effect.gen(function* () {
      const { stored, layer } = layerWith();
      const limit = { maxRequests: 2, window: 60_000, blockDuration: 120_000 };
      const results = yield* Effect.gen(function* () {
        yield* TestClock.setTime(1_000_000);
        return yield* Effect.forEach([1, 2, 3], () => Effect.result(consume(layer, "w", limit)), {
          concurrency: 1,
        });
      }).pipe(Effect.provide(TestClock.layer()));
      expect(results.map(Result.isSuccess)).toEqual([true, true, false]);
      const failure = results[2];
      const error =
        failure !== undefined && Result.isFailure(failure) ? failure.failure : undefined;
      const retryAfter = error instanceof RateLimitError ? error.retryAfter : undefined;
      expect(retryAfter && Duration.toMillis(retryAfter)).toBe(120_000);
      expect(Option.getOrUndefined(MutableHashMap.get(stored, "w"))?.blockedUntil).toBe(
        1_000_000 + 120_000,
      );
    }),
  );
});
