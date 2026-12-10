import { describe, it, expect } from "vite-plus/test";
import * as Clock from "effect/Clock";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Option from "effect/Option";
import { TestClock } from "effect/testing";
import {
  make,
  RATE_LIMIT_EXCEEDED_MESSAGE,
  type RateLimitConfig,
  type RateLimitEntry,
  RateLimitStore,
} from "./RateLimit.ts";
import { RateLimitError } from "./Errors.ts";
import { memoryRateLimitStore } from "./testing/MemoryStores.ts";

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
  Effect.runPromise(
    Effect.flatMap(make, (limiter) => Effect.flip(limiter.checkLimit(key, config))).pipe(
      Effect.provide(layer),
    ),
  );

const config = { maxRequests: 2, windowMs: 60_000 };
// Far in the future (2100-01-01), so the window is still open.
const OPEN_UNTIL = 4_102_444_800_000;

describe("RateLimiter.checkLimit", () => {
  it("allows a key with no entry", async () => {
    const { layer } = makeStore();
    const result = await checkLimit(layer, "fresh", config);
    expect(result).toBe(true);
  });

  it("allows a key whose window has closed, however many requests it counted", async () => {
    const { layer } = makeStore({ key: "old", count: 99, resetAt: 1 });
    const result = await checkLimit(layer, "old", config);
    expect(result).toBe(true);
  });

  it("allows a key under its limit in an open window", async () => {
    const { layer } = makeStore({ key: "under", count: 1, resetAt: OPEN_UNTIL });
    const result = await checkLimit(layer, "under", config);
    expect(result).toBe(true);
  });

  it("refuses a blocked key until the block lifts", async () => {
    const { layer } = makeStore({
      key: "blocked",
      count: 0,
      resetAt: 1,
      blockedUntil: OPEN_UNTIL,
    });
    const error = await refusal(layer, "blocked", config);
    expect(error).toBeInstanceOf(RateLimitError);
    expect(error).toMatchObject({ key: "blocked" });
  });

  it("refuses with a fixed message, so a forwarded answer names no key", async () => {
    const key = "ip:signin:203.0.113.7";
    const { layer } = makeStore({ key, count: 0, resetAt: 1, blockedUntil: OPEN_UNTIL });
    const error = await refusal(layer, key, config);
    expect(error).toMatchObject({ message: RATE_LIMIT_EXCEEDED_MESSAGE, key });
  });

  it("refuses a key at its limit without blocking it when no block is configured", async () => {
    const entry: RateLimitEntry = { key: "full", count: 2, resetAt: OPEN_UNTIL };
    const { layer, stored } = makeStore(entry);
    const error = await refusal(layer, "full", config);
    expect(error).toBeInstanceOf(RateLimitError);
    expect(Option.getOrUndefined(MutableHashMap.get(stored, "full"))).toEqual(entry);
  });

  it("blocks a key at its limit when a block duration is configured", async () => {
    const { layer, stored } = makeStore({ key: "full", count: 2, resetAt: OPEN_UNTIL });
    const error = await refusal(layer, "full", { ...config, blockDurationMs: 60_000 });
    expect(error).toBeInstanceOf(RateLimitError);
    expect(Option.getOrUndefined(MutableHashMap.get(stored, "full"))?.blockedUntil).toBeGreaterThan(
      0,
    );
  });
});

const consume = (layer: Layer.Layer<RateLimitStore>, key: string, limit: RateLimitConfig) =>
  Effect.flatMap(make, (limiter) => limiter.consumeToken(key, limit)).pipe(Effect.provide(layer));

describe("RateLimiter.consumeToken", () => {
  it("allows up to the limit in a window, then refuses", async () => {
    const { layer } = makeStore();
    const results = await Effect.runPromise(
      Effect.forEach([1, 2, 3], () => Effect.result(consume(layer, "seq", config)), {
        concurrency: 1,
      }),
    );
    expect(results.map(Result.isSuccess)).toEqual([true, true, false]);
  });

  it("allows only the limit when requests arrive concurrently", async () => {
    const { layer, stored } = makeStore();
    const limit = { maxRequests: 5, windowMs: 60_000 };
    const results = await Effect.runPromise(
      Effect.forEach(
        Array.from({ length: 50 }),
        () => Effect.result(consume(layer, "burst", limit)),
        {
          concurrency: "unbounded",
        },
      ),
    );
    expect(results.filter(Result.isSuccess)).toHaveLength(5);
    expect(Option.getOrUndefined(MutableHashMap.get(stored, "burst"))?.count).toBe(50);
  });

  it("starts a new window once the old one has expired", async () => {
    const { layer, stored } = makeStore({ key: "old", count: 99, resetAt: 1 });
    await Effect.runPromise(consume(layer, "old", config));
    expect(Option.getOrUndefined(MutableHashMap.get(stored, "old"))?.count).toBe(1);
  });

  it("refuses a blocked key even after its window has expired", async () => {
    const { layer } = makeStore({ key: "blocked", count: 2, resetAt: 1, blockedUntil: OPEN_UNTIL });
    const error = await Effect.runPromise(Effect.flip(consume(layer, "blocked", config)));
    expect(error).toBeInstanceOf(RateLimitError);
  });

  it("blocks a key that goes over its limit when a block duration is configured", async () => {
    const { layer, stored } = makeStore({ key: "full", count: 2, resetAt: OPEN_UNTIL });
    const error = await Effect.runPromise(
      Effect.flip(consume(layer, "full", { ...config, blockDurationMs: 60_000 })),
    );
    expect(error).toBeInstanceOf(RateLimitError);
    expect(Option.getOrUndefined(MutableHashMap.get(stored, "full"))?.blockedUntil).toBeGreaterThan(
      0,
    );
  });

  it("reports retryAfter as the Duration until the window resets", async () => {
    const { layer } = makeStore();
    const error = await Effect.runPromise(
      Effect.gen(function* () {
        yield* TestClock.setTime(1_000_000);
        yield* consume(layer, "timed", { maxRequests: 1, windowMs: 60_000 });
        yield* TestClock.adjust("15 seconds");
        return yield* Effect.flip(consume(layer, "timed", { maxRequests: 1, windowMs: 60_000 }));
      }).pipe(Effect.provide(TestClock.layer())),
    );
    expect(error).toBeInstanceOf(RateLimitError);
    const retryAfter = error instanceof RateLimitError ? error.retryAfter : undefined;
    expect(retryAfter && Duration.toMillis(retryAfter)).toBe(45_000);
  });
});
