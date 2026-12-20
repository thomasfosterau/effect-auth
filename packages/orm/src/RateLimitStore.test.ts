import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Option from "effect/Option";
import { afterAll, beforeAll, describe, expect, it } from "vite-plus/test";
import * as Auth from "@thomasfosterau/effect-auth";
import { resolveRateLimitTable } from "./Columns.ts";
import * as RateLimitStore from "./RateLimitStore.ts";
import { engines, runtime } from "./testing/Engines.ts";

const seed = (entries: ReadonlyArray<Auth.RateLimit.RateLimitEntry>) =>
  Effect.gen(function* () {
    const store = yield* Auth.RateLimit.RateLimitStore;
    yield* Effect.forEach(entries, (entry) => store.set(entry.key, entry, 60), {
      concurrency: 1,
      discard: true,
    });
  });

const present = (keys: ReadonlyArray<string>) =>
  Effect.gen(function* () {
    const store = yield* Auth.RateLimit.RateLimitStore;
    return yield* Effect.filter(keys, (key) => Effect.map(store.get(key), Option.isSome), {
      concurrency: 1,
    });
  });

// Integration level: the purge's predicate and its limited form run on each engine.
engines.forEach(({ label, tables, database }) => {
  describe(`${label}: RateLimitStore.purgeExpired`, () => {
    const stores = runtime(RateLimitStore.layer(tables), database);
    beforeAll(() => stores.runPromise(Effect.void));
    afterAll(() => stores.dispose());

    it("deletes the counters whose window and block have both passed", async () => {
      const now = DateTime.toEpochMillis(await stores.runPromise(DateTime.now));
      const past = now - 60_000;
      const future = now + 60_000;
      const survivors = await stores.runPromise(
        Effect.gen(function* () {
          yield* seed([
            { key: "spent", count: 3, resetAt: past },
            { key: "spent-block", count: 3, resetAt: past, blockedUntil: past },
            { key: "open", count: 1, resetAt: future },
            { key: "blocked", count: 9, resetAt: past, blockedUntil: future },
          ]);
          yield* RateLimitStore.purgeExpired(tables);
          return yield* present(["spent", "spent-block", "open", "blocked"]);
        }),
      );
      expect(survivors).toEqual(["open", "blocked"]);
    });

    it("deletes at most `limit` counters a sweep", async () => {
      const now = DateTime.toEpochMillis(await stores.runPromise(DateTime.now));
      const survivors = await stores.runPromise(
        Effect.gen(function* () {
          yield* seed([
            { key: "a", count: 1, resetAt: now - 60_000 },
            { key: "b", count: 1, resetAt: now - 60_000 },
            { key: "c", count: 1, resetAt: now + 60_000 },
          ]);
          yield* RateLimitStore.purgeExpired(resolveRateLimitTable(tables), { limit: 1 });
          return yield* present(["a", "b", "c"]);
        }),
      );
      expect(survivors).toHaveLength(2);
      expect(survivors).toContain("c");
    });

    it("refuses a limit that is not a positive integer", async () => {
      const errors = await stores.runPromise(
        Effect.forEach(
          [0, -1, 2.5],
          (limit) => Effect.flip(RateLimitStore.purgeExpired(tables, { limit })),
          { concurrency: 1 },
        ),
      );
      expect(errors.map((error) => error._tag)).toEqual(["AuthError", "AuthError", "AuthError"]);
    });
  });
});
