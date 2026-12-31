import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import { RateLimiter as PersistenceRateLimiter } from "effect/persistence";
import * as TestClock from "effect/testing/TestClock";
import * as RateLimitPersistence from "./RateLimitPersistence.ts";
import {
  RATE_LIMIT_EXCEEDED_MESSAGE,
  RateLimiter,
  RateLimitStore,
  RateLimitPresets,
} from "./RateLimit.ts";
import { RateLimitError } from "./Errors.ts";

/**
 * The persistence facade + an in-memory persistence store. The legacy
 * `RateLimitStoreTag` requirement declared on the interface methods is unused by
 * this backend, so a no-op satisfies the type.
 */
const Live = Layer.mergeAll(
  RateLimitPersistence.rateLimiterPersistenceLayer.pipe(
    Layer.provide(PersistenceRateLimiter.layer),
    Layer.provide(PersistenceRateLimiter.layerStoreMemory),
  ),
  // SAFETY: this backend never reads `RateLimitStore`; only the interface's
  // legacy requirement asks for it.
  Layer.mock(RateLimitStore, {}),
);

const run = <A, E>(eff: Effect.Effect<A, E, RateLimiter | RateLimitStore>) =>
  eff.pipe(Effect.provide(Live));

describe("RateLimitPersistence.rateLimiterPersistenceLayer", () => {
  it.effect("consumeToken allows up to the limit then fails with RateLimitError", () =>
    Effect.gen(function* () {
      const config = { maxRequests: 3, window: 60_000 };
      const result = yield* run(
        Effect.gen(function* () {
          const rl = yield* RateLimiter;
          yield* rl.consumeToken("k1", config);
          yield* rl.consumeToken("k1", config);
          yield* rl.consumeToken("k1", config);
          return yield* Effect.catch(rl.consumeToken("k1", config), (error) =>
            Effect.succeed(error),
          );
        }),
      );
      assert.instanceOf(result, RateLimitError);
      expect(result.key).toBe("k1");
      // The same Duration RateLimit.make reports: at most the window, not a bare number.
      assert.isTrue(result.retryAfter !== undefined && Duration.isDuration(result.retryAfter));
      expect(Duration.toMillis(result.retryAfter ?? Duration.zero)).toBeLessThanOrEqual(60_000);
      expect(Duration.toMillis(result.retryAfter ?? Duration.zero)).toBeGreaterThan(0);
    }),
  );

  it.effect("checkLimit reflects remaining capacity without failing", () =>
    Effect.gen(function* () {
      const config = { maxRequests: 1, window: 60_000 };
      const [before, after] = yield* run(
        Effect.gen(function* () {
          const rl = yield* RateLimiter;
          const checkBefore = yield* rl.checkLimit("k2", config);
          yield* rl.consumeToken("k2", config);
          const checkAfter = yield* rl.checkLimit("k2", config);

          return [checkBefore, checkAfter] as const;
        }),
      );
      expect(before).toBe(true);
      expect(after).toBe(false);
    }),
  );

  it.effect("getRemainingTokens decreases as tokens are consumed", () =>
    Effect.gen(function* () {
      const config = { maxRequests: 2, window: 60_000 };
      const [start, mid, end] = yield* run(
        Effect.gen(function* () {
          const rl = yield* RateLimiter;
          const atStart = yield* rl.getRemainingTokens("k3", config);
          yield* rl.consumeToken("k3", config);
          const atMid = yield* rl.getRemainingTokens("k3", config);
          yield* rl.consumeToken("k3", config);
          const atEnd = yield* rl.getRemainingTokens("k3", config);

          return [atStart, atMid, atEnd] as const;
        }),
      );
      expect(start).toBe(2);
      expect(mid).toBe(1);
      expect(end).toBe(0);
    }),
  );

  it.effect("keeps working with the existing RateLimitPresets", () =>
    Effect.gen(function* () {
      // RateLimitPresets.login = 5 attempts; the 6th must be rejected.
      const result = yield* run(
        Effect.gen(function* () {
          const rl = yield* RateLimiter;
          yield* Effect.forEach(
            Array.range(1, 5),
            () => rl.consumeToken("login:user", RateLimitPresets.login),
            { concurrency: 1, discard: true },
          );
          return yield* Effect.catch(
            rl.consumeToken("login:user", RateLimitPresets.login),
            (error) => Effect.succeed(error),
          );
        }),
      );
      expect(result).toBeInstanceOf(RateLimitError);
    }),
  );

  it.effect(
    "applies blockDuration: the key stays refused after its window resets, until the block ends",
    () =>
      Effect.gen(function* () {
        const config = { maxRequests: 2, window: 60_000, blockDuration: 600_000 };
        const outcomes = yield* Effect.gen(function* () {
          const rl = yield* RateLimiter;
          const attempt = Effect.match(rl.consumeToken("blocked", config), {
            onFailure: (error) => (error instanceof RateLimitError ? error : "fault"),
            onSuccess: () => "ok" as const,
          });
          yield* TestClock.setTime(1_000_000);
          const first = [yield* attempt, yield* attempt, yield* attempt];
          // Past the window, inside the block.
          yield* TestClock.adjust(Duration.minutes(2));
          const inBlock = yield* attempt;
          const remaining = yield* rl.getRemainingTokens("blocked", config);
          const checked = yield* Effect.flip(rl.checkLimit("blocked", config));
          // Past the block.
          yield* TestClock.adjust(Duration.minutes(9));
          const after = yield* attempt;

          return { first, inBlock, remaining, checked, after };
        }).pipe(Effect.provide(Layer.mergeAll(Live, TestClock.layer())));
        expect(outcomes.first.slice(0, 2)).toEqual(["ok", "ok"]);
        const refused = outcomes.first[2];
        assert.instanceOf(refused, RateLimitError);
        expect(Duration.toMillis(refused.retryAfter ?? Duration.zero)).toBe(600_000);
        assert.instanceOf(outcomes.inBlock, RateLimitError);
        expect(Duration.toMillis(outcomes.inBlock.retryAfter ?? Duration.zero)).toBe(480_000);
        expect(outcomes.remaining).toBe(0);
        expect(outcomes.checked._tag).toBe("RateLimitError");
        expect(outcomes.after).toBe("ok");
      }),
  );

  it.effect("keeps a key's block apart from every application key", () =>
    Effect.gen(function* () {
      const blocking = { maxRequests: 1, window: 60_000, blockDuration: 600_000 };
      const once = { maxRequests: 1, window: 60_000 };
      const outcomes = yield* run(
        Effect.gen(function* () {
          const rl = yield* RateLimiter;
          // Application keys spelled like another key's block or window.
          yield* Effect.forEach(
            ["x:blocked", "blocked:x", "window:x"],
            (key) => rl.consumeToken(key, once),
            { concurrency: 1 },
          );
          const firstResult = yield* Effect.result(rl.consumeToken("x", blocking));
          yield* rl.consumeToken("y", blocking);
          yield* Effect.flip(rl.consumeToken("y", blocking));
          const secondResult = yield* Effect.result(rl.consumeToken("y:blocked", once));

          return [firstResult._tag, secondResult._tag];
        }),
      );
      expect(outcomes).toEqual(["Success", "Success"]);
    }),
  );

  it.effect("without blockDurationMs, admits the key again once its window resets", () =>
    Effect.gen(function* () {
      const config = { maxRequests: 1, window: 60_000 };
      const outcomes = yield* Effect.gen(function* () {
        const rl = yield* RateLimiter;
        const attempt = Effect.match(rl.consumeToken("unblocked", config), {
          onFailure: () => "refused" as const,
          onSuccess: () => "ok" as const,
        });
        yield* TestClock.setTime(1_000_000);
        const first = [yield* attempt, yield* attempt];
        yield* TestClock.adjust(Duration.minutes(2));

        return [...first, yield* attempt];
      }).pipe(Effect.provide(Layer.mergeAll(Live, TestClock.layer())));
      expect(outcomes).toEqual(["ok", "refused", "ok"]);
    }),
  );

  it.effect("refuses with a fixed message that names no key", () =>
    Effect.gen(function* () {
      const config = { maxRequests: 0, window: 60_000 };
      const error = yield* run(
        Effect.flip(
          Effect.gen(function* () {
            const rl = yield* RateLimiter;
            yield* rl.consumeToken("ip:signin:203.0.113.7", config);
          }),
        ),
      );
      expect(error.message).toBe(RATE_LIMIT_EXCEEDED_MESSAGE);
      expect(error.message).not.toContain("203.0.113.7");
    }),
  );
});
