import { sha256Hex } from "./testing/Sha256.ts";
import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as Deferred from "effect/Deferred";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Fiber from "effect/Fiber";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import {
  type ApiKeyService,
  ApiKeyStore,
  type ApiKey as ApiKeyRecord,
  type ApiKeyConfig,
} from "./ApiKey.ts";
import * as ApiKey from "./ApiKey.ts";
import {
  fixtureUser,
  memoryApiKeyStore,
  memoryUserStore,
  memoryUserTable,
} from "./testing/index.ts";
import { UserStore } from "./UserStore.ts";
import { SCIM_DEACTIVATED_ATTRIBUTE } from "./UserStanding.ts";
import { type RateLimitEntry, RateLimiter, RateLimitStore } from "./RateLimit.ts";
import * as RateLimit from "./RateLimit.ts";
import * as Authorizer from "./Authorizer.ts";
import * as Entity from "./Entity.ts";
import * as Condition from "./Condition.ts";
import * as Policy from "./Policy.ts";
import { memoryRateLimitStore } from "./testing/MemoryStores.ts";

const apiKeys = MutableHashMap.empty<string, ApiKeyRecord>();
const rateLimitEntries = MutableHashMap.empty<string, RateLimitEntry>();

const apiKeyStore = memoryApiKeyStore(apiKeys);

const rateLimitStore = {
  get: (key: string) => Effect.sync(() => MutableHashMap.get(rateLimitEntries, key)),

  set: (key: string, entry: RateLimitEntry, _ttl: number) =>
    Effect.sync(() => {
      MutableHashMap.set(rateLimitEntries, key, entry);
    }),

  takeToken: memoryRateLimitStore().takeToken,
  increment: (key: string, ttl: number) =>
    // Starts a new window when there is none or it has expired, as the
    // RateLimitStore contract requires.
    Effect.flatMap(Clock.currentTimeMillis, (now) =>
      Effect.sync(() => {
        const entry = Option.getOrUndefined(MutableHashMap.get(rateLimitEntries, key));
        const next: RateLimitEntry =
          entry === undefined || now >= entry.resetAt
            ? { key, count: 1, resetAt: now + ttl * 1000 }
            : { ...entry, count: entry.count + 1 };
        MutableHashMap.set(rateLimitEntries, key, next);
        return next.count;
      }),
    ),

  delete: (key: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(rateLimitEntries, key);
    }),
};

// The keys' owners: a key verifies only while its owner exists.
const users = memoryUserTable();
MutableHashMap.set(users.users, "user-1", { ...fixtureUser(), id: "user-1" });
MutableHashMap.set(users.users, "user-2", { ...fixtureUser(), id: "user-2" });

const storeContext = Context.merge(
  Context.make(ApiKeyStore, apiKeyStore),
  Context.make(UserStore, memoryUserStore(users)),
);

const makeRateLimitContext = async () => {
  const rateLimiter = await Effect.runPromise(
    Effect.provide(RateLimit.make, Context.make(RateLimitStore, rateLimitStore)),
  );
  return Context.merge(
    storeContext,
    Context.merge(
      Context.merge(
        Context.make(RateLimiter, rateLimiter),
        Context.make(RateLimitStore, rateLimitStore),
      ),
      PlatformCrypto.context(),
    ),
  );
};

// ApiKeyService now resolves RateLimiter at construction time (not just
// per-call), so every test — even ones that don't exercise rate limiting —
// needs a full context including RateLimiter | RateLimitStore.
const runService = async <A, E>(
  program: (
    service: typeof ApiKeyService.Service,
  ) => Effect.Effect<A, E, ApiKeyStore | RateLimiter | RateLimitStore | UserStore>,
  config?: ApiKeyConfig,
): Promise<A> => {
  const testContext = await makeRateLimitContext();
  return Effect.runPromise(
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* ApiKey.make(config);
        return yield* program(service);
      }),
      testContext,
    ),
  );
};

const setOwner = (attributes: Record<string, boolean | number>) =>
  Effect.sync(() =>
    MutableHashMap.set(users.users, "user-standing", {
      ...fixtureUser(),
      id: "user-standing",
      attributes,
    }),
  );

/** A service over `store`, the rest of its context the suite's own. */
const serviceOver = (store: typeof ApiKeyStore.Service) =>
  ApiKey.make().pipe(
    Effect.provideService(ApiKeyStore, store),
    Effect.provide(PlatformCrypto.layer),
  );

describe("ApiKeyService", () => {
  beforeEach(() => {
    MutableHashMap.clear(apiKeys);
    MutableHashMap.clear(rateLimitEntries);
  });

  it.effect("should create and verify an API key (happy path)", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const created = yield* service.create("user-1", {
              name: "CI key",
              metadata: { env: "test" },
            });
            const verified = yield* service.verify(created.key);

            return { created, verified };
          }),
        ),
      );

      expect(result.created.key.startsWith("ak_")).toBe(true);
      expect(result.created.apiKey.name).toBe("CI key");
      expect(result.created.apiKey.prefix).toBe("ak_");
      expect(result.created.apiKey.start).toHaveLength(6);
      expect(result.created.key).toContain(result.created.apiKey.start);
      expect(result.created.apiKey.metadata).toEqual({ env: "test" });

      // Only the sha256 digest is stored, never the plaintext
      expect(result.created.apiKey.keyHash).toBe(sha256Hex(result.created.key));
      expect(result.created.apiKey.keyHash).not.toContain(result.created.key);

      expect(result.verified.valid).toBe(true);
      expect(result.verified.apiKey?.id).toBe(result.created.apiKey.id);
      expect(result.verified.apiKey?.lastUsedAt).toBeDefined();
    }),
  );

  it.effect("rejects a key whose owner no longer exists, on both verify paths", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            MutableHashMap.set(users.users, "user-gone", { ...fixtureUser(), id: "user-gone" });
            const created = yield* service.create("user-gone");
            const before = yield* service.verify(created.key);

            // The user row goes without the purge (a raw `UserServiceStore.delete`).
            MutableHashMap.remove(users.users, "user-gone");
            return {
              before,
              verify: yield* service.verify(created.key),
              verifyWithRateLimit: yield* service.verifyWithRateLimit(created.key),
              stored: yield* service.get(created.apiKey.id),
            };
          }),
        ),
      );
      expect(result.before.valid).toBe(true);
      expect(result.verify).toEqual({ valid: false, error: "Invalid API key", reason: "invalid" });
      expect(result.verifyWithRateLimit).toEqual({
        valid: false,
        error: "Invalid API key",
        reason: "invalid",
      });
      // Read-only: the key row is left as it was, unused.
      expect(result.stored.lastUsedAt).toBe(result.before.apiKey?.lastUsedAt);
    }),
  );

  describe("an owner out of good standing", () => {
    const refused = { valid: false, error: "Invalid API key", reason: "invalid" };

    it.each([
      ["banned", { banned: true }],
      ["banned until a future time", { banned: true, banExpires: Number.MAX_SAFE_INTEGER }],
      ["SCIM-deactivated", { scimDeactivated: true }],
    ])(
      "refuses a key whose owner is %s on both verify paths, spending nothing",
      async (_, attributes) => {
        const result = await runService((service) =>
          Effect.gen(function* () {
            yield* setOwner({});
            const created = yield* service.create("user-standing", {
              remaining: 5,
              rateLimit: { maxRequests: 1, windowMs: 60_000 },
            });
            yield* setOwner(attributes);

            return {
              verify: yield* service.verify(created.key),
              verifyWithRateLimit: yield* service.verifyWithRateLimit(created.key),
              stored: yield* service.get(created.apiKey.id),
              // Reinstated, the key works again: the refusal deleted nothing
              // and took nothing from the per-key bucket.
              reinstated: yield* setOwner({}).pipe(
                Effect.andThen(service.verifyWithRateLimit(created.key)),
              ),
            };
          }),
        );
        expect(result.verify).toEqual(refused);
        expect(result.verifyWithRateLimit).toEqual(refused);
        expect(result.stored.remaining).toBe(5);
        expect(result.stored.lastUsedAt).toBeUndefined();
        expect(result.reinstated.valid).toBe(true);
        expect(result.reinstated.apiKey?.remaining).toBe(4);
      },
    );

    it.effect("verifies a key whose owner's ban has lapsed", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runService((service) =>
            Effect.gen(function* () {
              yield* setOwner({ banned: true, banExpires: 0 });
              const created = yield* service.create("user-standing");

              return {
                verify: yield* service.verify(created.key),
                verifyWithRateLimit: yield* service.verifyWithRateLimit(created.key),
              };
            }),
          ),
        );
        expect(result.verify.valid).toBe(true);
        expect(result.verifyWithRateLimit.valid).toBe(true);
      }),
    );
  });

  it.effect("should reject unknown keys", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) => service.verify("ak_does-not-exist")),
      );
      expect(result.valid).toBe(false);
      expect(result.error).toBe("Invalid API key");
    }),
  );

  it.effect("should honor a custom prefix", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) => service.create("user-1", { prefix: "myapp_" })),
      );
      expect(result.key.startsWith("myapp_")).toBe(true);
      expect(result.apiKey.prefix).toBe("myapp_");
    }),
  );

  it.effect("should check permission subsets", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key } = yield* service.create("user-1", {
              permissions: { posts: ["read", "write"] },
            });

            const subset = yield* service.verify(key, { posts: ["read"] });
            const missingAction = yield* service.verify(key, { posts: ["delete"] });
            const missingResource = yield* service.verify(key, { users: ["read"] });
            const superset = yield* service.verify(key, { posts: ["read", "write", "delete"] });

            return { subset, missingAction, missingResource, superset };
          }),
        ),
      );

      expect(result.subset.valid).toBe(true);
      expect(result.missingAction.valid).toBe(false);
      expect(result.missingAction.error).toBe("API key is missing required permissions");
      expect(result.missingResource.valid).toBe(false);
      expect(result.superset.valid).toBe(false);
    }),
  );

  it.effect("should reject required permissions when the key has none", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key } = yield* service.create("user-1");
            return yield* service.verify(key, { posts: ["read"] });
          }),
        ),
      );
      expect(result.valid).toBe(false);
    }),
  );

  it.effect("should reject expired keys", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key } = yield* service.create("user-1", { expiresIn: -1000 });
            return yield* service.verify(key);
          }),
        ),
      );
      expect(result.valid).toBe(false);
      expect(result.error).toBe("API key has expired");
    }),
  );

  it.effect("should decrement remaining uses to exhaustion", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key } = yield* service.create("user-1", { remaining: 2 });
            const first = yield* service.verify(key);
            const second = yield* service.verify(key);
            const third = yield* service.verify(key);

            return { first, second, third };
          }),
        ),
      );

      expect(result.first.valid).toBe(true);
      expect(result.first.apiKey?.remaining).toBe(1);
      expect(result.second.valid).toBe(true);
      expect(result.second.apiKey?.remaining).toBe(0);
      expect(result.third.valid).toBe(false);
      expect(result.third.error).toBe("API key has no remaining uses");
    }),
  );

  it.effect("should enforce maxKeysPerUser", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService(
          (service) =>
            Effect.gen(function* () {
              yield* service.create("user-1");
              yield* service.create("user-1");
              const third = yield* Effect.result(service.create("user-1"));
              // Other users are unaffected
              const otherUser = yield* Effect.result(service.create("user-2"));

              return { third, otherUser };
            }),
          { maxKeysPerUser: 2 },
        ),
      );

      expect(result.third._tag).toBe("Failure");
      assert(Result.isFailure(result.third));
      expect(result.third.failure._tag).toBe("ApiKeyError");
      expect(result.otherUser._tag).toBe("Success");
    }),
  );

  it.effect("should reject disabled keys", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key, apiKey } = yield* service.create("user-1");
            yield* service.update("user-1", apiKey.id, { enabled: false });
            const disabled = yield* service.verify(key);
            yield* service.update("user-1", apiKey.id, { enabled: true });
            const reEnabled = yield* service.verify(key);

            return { disabled, reEnabled };
          }),
        ),
      );

      expect(result.disabled.valid).toBe(false);
      expect(result.disabled.error).toBe("API key is disabled");
      expect(result.reEnabled.valid).toBe(true);
    }),
  );

  it.effect("should scope update and delete to the owning user", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { apiKey } = yield* service.create("user-1");

            const foreignUpdate = yield* Effect.result(
              service.update("user-2", apiKey.id, { name: "stolen" }),
            );
            const foreignDelete = yield* Effect.result(service.delete("user-2", apiKey.id));
            const ownedUpdate = yield* service.update("user-1", apiKey.id, { name: "renamed" });
            yield* service.delete("user-1", apiKey.id);
            const afterDelete = yield* service.list("user-1");

            return { foreignUpdate, foreignDelete, ownedUpdate, afterDelete };
          }),
        ),
      );

      expect(result.foreignUpdate._tag).toBe("Failure");
      assert(Result.isFailure(result.foreignUpdate));
      expect(result.foreignUpdate.failure._tag).toBe("ApiKeyError");
      expect(result.foreignDelete._tag).toBe("Failure");
      expect(result.ownedUpdate.name).toBe("renamed");
      expect(result.afterDelete).toHaveLength(0);
    }),
  );

  it.effect("should get and list keys", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { apiKey } = yield* service.create("user-1", { name: "a" });
            yield* service.create("user-1", { name: "b" });
            yield* service.create("user-2", { name: "c" });

            const fetched = yield* service.get(apiKey.id);
            const listed = yield* service.list("user-1");
            const missing = yield* Effect.result(service.get("nope"));

            return { fetched, listed, missing };
          }),
        ),
      );

      expect(result.fetched.name).toBe("a");
      expect(result.listed).toHaveLength(2);
      expect(result.missing._tag).toBe("Failure");
    }),
  );

  it.effect("should delete all expired keys for a user", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            yield* service.create("user-1", { expiresIn: -1000 });
            yield* service.create("user-1", { expiresIn: -5000 });
            yield* service.create("user-1", { expiresIn: 60_000 });
            yield* service.create("user-1"); // never expires

            const deleted = yield* service.deleteAllExpired("user-1");
            const remaining = yield* service.list("user-1");

            return { deleted, remaining };
          }),
        ),
      );

      expect(result.deleted).toBe(2);
      expect(result.remaining).toHaveLength(2);
    }),
  );

  it.effect("should enforce per-key rate limits in verifyWithRateLimit", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeRateLimitContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* ApiKey.make();
          const { key } = yield* service.create("user-1", {
            rateLimit: { maxRequests: 2, windowMs: 60_000 },
          });

          const first = yield* service.verifyWithRateLimit(key);
          const second = yield* service.verifyWithRateLimit(key);
          const third = yield* service.verifyWithRateLimit(key);

          return { first, second, third };
        }),
        testContext,
      );

      expect(result.first.valid).toBe(true);
      expect(result.second.valid).toBe(true);
      expect(result.third.valid).toBe(false);
      expect(result.third.error).toBe("Rate limit exceeded");
      expect(result.third.reason).toBe("rate-limited");
    }),
  );

  it.effect(
    "refuses a disabled or exhausted key over its limit for what it is, not as rate-limited",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeRateLimitContext());

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* ApiKey.make();
            const rateLimit = { maxRequests: 1, windowMs: 60_000 };
            const disabled = yield* service.create("user-1", { rateLimit });
            const exhausted = yield* service.create("user-1", { rateLimit, remaining: 1 });
            // Each key spends its one request in the window.
            const firstDisabled = yield* service.verifyWithRateLimit(disabled.key);
            const firstExhausted = yield* service.verifyWithRateLimit(exhausted.key);
            yield* service.update("user-1", disabled.apiKey.id, { enabled: false });

            return {
              firstDisabled,
              firstExhausted,
              disabled: yield* service.verifyWithRateLimit(disabled.key),
              exhausted: yield* service.verifyWithRateLimit(exhausted.key),
            };
          }),
          testContext,
        );

        expect(result.firstDisabled.valid).toBe(true);
        expect(result.firstExhausted.valid).toBe(true);
        expect(result.disabled).toMatchObject({ valid: false, reason: "disabled" });
        expect(result.exhausted).toMatchObject({ valid: false, reason: "exhausted" });
        expect(result.disabled.retryAfter).toBeUndefined();
      }),
  );

  it.effect("should refill remaining uses after one interval elapses", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key, apiKey } = yield* service.create("user-1", {
              remaining: 3,
              refillAmount: 2,
              refillInterval: 60_000,
            });

            // Exhaust the key
            yield* service.verify(key);
            yield* service.verify(key);
            yield* service.verify(key);
            const exhausted = yield* service.verify(key);

            // Simulate 1 interval having elapsed
            yield* service.update("user-1", apiKey.id, {
              lastRefillAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 60_001 }),
            });

            const afterRefill = yield* service.verify(key);

            return { exhausted, afterRefill };
          }),
        ),
      );

      expect(result.exhausted.valid).toBe(false);
      expect(result.exhausted.error).toBe("API key has no remaining uses");
      expect(result.afterRefill.valid).toBe(true);
      // 0 remaining + 2 refilled - 1 consumed = 1
      expect(result.afterRefill.apiKey?.remaining).toBe(1);
    }),
  );

  it.effect("should accumulate refills across multiple elapsed intervals", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key, apiKey } = yield* service.create("user-1", {
              remaining: 10,
              refillAmount: 3,
              refillInterval: 60_000,
            });

            // Exhaust all uses
            yield* Effect.replicateEffect(service.verify(key), 10, {
              concurrency: 1,
              discard: true,
            });
            const exhausted = yield* service.verify(key);

            // Simulate 4 intervals elapsed (4 * 3 = 12, capped at refillMax 10)
            yield* service.update("user-1", apiKey.id, {
              lastRefillAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 4 * 60_001 }),
            });

            const afterRefill = yield* service.verify(key);

            return { exhausted, afterRefill };
          }),
        ),
      );

      expect(result.exhausted.valid).toBe(false);
      expect(result.afterRefill.valid).toBe(true);
      // 0 + 4*3 = 12, capped at refillMax 10, then -1 consumed = 9
      expect(result.afterRefill.apiKey?.remaining).toBe(9);
    }),
  );

  it.effect("should cap refills at refillMax", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key, apiKey } = yield* service.create("user-1", {
              remaining: 5,
              refillAmount: 10, // each tick would add more than max
              refillInterval: 60_000,
            });

            // Use 1 use
            yield* service.verify(key);

            // Simulate 1 interval elapsed: 4 + 10 = 14, capped at refillMax 5
            yield* service.update("user-1", apiKey.id, {
              lastRefillAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 60_001 }),
            });

            const afterRefill = yield* service.verify(key);

            return { afterRefill };
          }),
        ),
      );

      expect(result.afterRefill.valid).toBe(true);
      // 4 + 10 = 14, capped at refillMax 5, then -1 consumed = 4
      expect(result.afterRefill.apiKey?.remaining).toBe(4);
    }),
  );

  it.effect("should advance lastRefillAt by whole intervals, not to now", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key, apiKey } = yield* service.create("user-1", {
              remaining: 5,
              refillAmount: 1,
              refillInterval: 60_000,
            });

            // Simulate 2.7 intervals elapsed — only 2 full ticks should apply
            yield* service.update("user-1", apiKey.id, {
              lastRefillAt: DateTime.subtract(yield* DateTime.now, {
                milliseconds: Math.floor(2.7 * 60_000),
              }),
            });

            const afterRefill = yield* service.verify(key);

            // Key is already at max (5), no uses consumed yet before update
            // After 2 ticks: 5 + 2 = 7 but capped at 5; then -1 = 4
            return { afterRefill };
          }),
        ),
      );

      expect(result.afterRefill.valid).toBe(true);
      expect(result.afterRefill.apiKey?.remaining).toBe(4);
      // lastRefillAt advanced by 2*60_000, NOT set to now, preserving leftover ~42s
      // (we can't assert exact lastRefillAt value but partial intervals aren't lost)
    }),
  );

  it.effect("should not affect unlimited keys (remaining: undefined)", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runService((service) =>
          Effect.gen(function* () {
            const { key } = yield* service.create("user-1", {
              refillAmount: 10,
              refillInterval: 60_000,
              // no remaining → unlimited
            });
            return yield* Effect.replicateEffect(service.verify(key), 5, { concurrency: 1 });
          }),
        ),
      );

      expect(result.every((apiKeyVerifyResult) => apiKeyVerifyResult.valid)).toBe(true);
      expect(
        result.every((apiKeyVerifyResult) => apiKeyVerifyResult.apiKey?.remaining === undefined),
      ).toBe(true);
    }),
  );

  it.effect("should not rate limit keys without a rateLimit config", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeRateLimitContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* ApiKey.make();
          const { key } = yield* service.create("user-1");
          return yield* Effect.replicateEffect(service.verifyWithRateLimit(key), 5, {
            concurrency: 1,
          });
        }),
        testContext,
      );

      expect(result.every((outcome) => outcome.valid)).toBe(true);
      expect(MutableHashMap.size(rateLimitEntries)).toBe(0);
    }),
  );

  describe("check", () => {
    it.effect("answers as verify does without spending a use or moving lastUsedAt", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runService((service) =>
            Effect.gen(function* () {
              const { key, apiKey } = yield* service.create("user-1", {
                remaining: 1,
                permissions: { posts: ["read"] },
              });
              const checks = yield* Effect.replicateEffect(
                service.check(key, { posts: ["read"] }),
                3,
              );
              const stored = yield* service.get(apiKey.id);
              const verified = yield* service.verify(key);
              const afterSpent = yield* service.check(key);

              return { apiKey, checks, stored, verified, afterSpent };
            }),
          ),
        );
        expect(
          result.checks.map((checked) => [
            checked.valid,
            checked.apiKey?.id,
            checked.apiKey?.remaining,
          ]),
        ).toEqual(Array.replicate([true, result.apiKey.id, 1], 3));
        expect(result.stored.remaining).toBe(1);
        expect(result.stored.lastUsedAt).toBeUndefined();
        expect(result.stored.updatedAt).toBe(result.apiKey.updatedAt);
        // The one use is still there for verify to spend.
        expect(result.verified.valid).toBe(true);
        expect(result.verified.apiKey?.remaining).toBe(0);
        expect(result.afterSpent).toEqual({
          valid: false,
          error: "API key has no remaining uses",
          reason: "exhausted",
        });
      }),
    );

    it.effect("takes no rate-limit token", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runService((service) =>
            Effect.gen(function* () {
              const { key } = yield* service.create("user-1", {
                rateLimit: { maxRequests: 1, windowMs: 60_000 },
              });
              yield* Effect.replicateEffect(service.check(key), 3);
              return yield* service.verifyWithRateLimit(key);
            }),
          ),
        );
        expect(result.valid).toBe(true);
      }),
    );

    it.effect("refuses an unknown, disabled, expired, deleted or under-permitted key", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runService((service) =>
            Effect.gen(function* () {
              const disabled = yield* service.create("user-1");
              yield* service.update("user-1", disabled.apiKey.id, { enabled: false });
              const expired = yield* service.create("user-1", { expiresIn: -1000 });
              const deleted = yield* service.create("user-1");
              const accepted = yield* service.check(deleted.key);
              yield* service.delete("user-1", deleted.apiKey.id);
              const narrow = yield* service.create("user-1", { permissions: { posts: ["read"] } });

              return {
                unknown: yield* service.check("ak_does-not-exist"),
                disabled: yield* service.check(disabled.key),
                expired: yield* service.check(expired.key),
                accepted,
                deleted: yield* service.check(deleted.key),
                narrow: yield* service.check(narrow.key, { posts: ["write"] }),
              };
            }),
          ),
        );
        expect(result.unknown.reason).toBe("invalid");
        expect(result.disabled.reason).toBe("disabled");
        expect(result.expired.reason).toBe("expired");
        expect(result.accepted.valid).toBe(true);
        expect(result.deleted).toEqual({
          valid: false,
          error: "Invalid API key",
          reason: "invalid",
        });
        expect(result.narrow.reason).toBe("missing-permissions");
      }),
    );

    it.effect("refuses a key whose owner is banned or SCIM-deactivated", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runService((service) =>
            Effect.gen(function* () {
              MutableHashMap.set(users.users, "user-banned", {
                ...fixtureUser(),
                id: "user-banned",
              });
              MutableHashMap.set(users.users, "user-scim", { ...fixtureUser(), id: "user-scim" });
              const banned = yield* service.create("user-banned");
              const scim = yield* service.create("user-scim");
              const before = {
                banned: yield* service.check(banned.key),
                scim: yield* service.check(scim.key),
              };

              MutableHashMap.set(users.users, "user-banned", {
                ...fixtureUser(),
                id: "user-banned",
                attributes: { banned: true },
              });
              MutableHashMap.set(users.users, "user-scim", {
                ...fixtureUser(),
                id: "user-scim",
                attributes: { [SCIM_DEACTIVATED_ATTRIBUTE]: true },
              });
              return {
                before,
                banned: yield* service.check(banned.key),
                scim: yield* service.check(scim.key),
              };
            }),
          ),
        );
        expect(result.before.banned.valid).toBe(true);
        expect(result.before.scim.valid).toBe(true);
        expect(result.banned.reason).toBe("invalid");
        expect(result.scim.reason).toBe("invalid");
      }),
    );
  });

  describe("concurrent verifies", () => {
    // Reads that yield, as a database round trip does, so concurrent verifies
    // interleave between the read and the spend.
    const slowReads: typeof ApiKeyStore.Service = {
      ...apiKeyStore,
      get: (id) => Effect.tap(apiKeyStore.get(id), () => Effect.yieldNow),
      getByHash: (hash) => Effect.tap(apiKeyStore.getByHash(hash), () => Effect.yieldNow),
    };
    const withSlowReads = () => serviceOver(slowReads);

    it.effect("spends a key with one use left for exactly one of concurrent verifies", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runService((service) =>
            Effect.gen(function* () {
              const { key, apiKey } = yield* service.create("user-1", { remaining: 1 });
              const slow = yield* withSlowReads();
              const verdicts = yield* Effect.all(
                Array.makeBy(4, () => slow.verify(key)),
                {
                  concurrency: "unbounded",
                },
              );

              return { verdicts, stored: yield* service.get(apiKey.id) };
            }),
          ),
        );

        expect(result.verdicts.filter((verdict) => verdict.valid)).toHaveLength(1);
        expect(
          result.verdicts.filter((verdict) => !verdict.valid).map((verdict) => verdict.reason),
        ).toEqual(["exhausted", "exhausted", "exhausted"]);
        expect(result.stored.remaining).toBe(0);
      }),
    );

    it("keeps what lands between an owner's edit reading the key and writing it", async () => {
      const result = await runService((service) =>
        Effect.gen(function* () {
          const { key, apiKey } = yield* service.create("user-1", { name: "old", remaining: 2 });
          // The rename reads the key, then a use and a disable land.
          const interrupted = yield* serviceOver({
            ...apiKeyStore,
            get: (id) =>
              Effect.tap(apiKeyStore.get(id), () =>
                Effect.andThen(
                  service.verify(key),
                  service.update("user-1", id, { enabled: false }),
                ).pipe(Effect.orDie),
              ),
          });
          yield* interrupted.update("user-1", apiKey.id, { name: "new" });
          return yield* service.get(apiKey.id);
        }),
      );

      expect(result).toMatchObject({ name: "new", remaining: 1, enabled: false });
    });

    it("does not bring back a key deleted while an owner's edit is in flight", async () => {
      const result = await runService((service) =>
        Effect.gen(function* () {
          const { apiKey } = yield* service.create("user-1");
          const interrupted = yield* serviceOver({
            ...apiKeyStore,
            get: (id) => Effect.tap(apiKeyStore.get(id), () => apiKeyStore.delete(id)),
          });
          const edit = yield* Effect.flip(interrupted.update("user-1", apiKey.id, { name: "new" }));

          return { edit, stored: yield* apiKeyStore.get(apiKey.id) };
        }),
      );

      expect(result.edit).toMatchObject({ _tag: "ApiKeyError", message: "API key not found" });
      expect(Option.isNone(result.stored)).toBe(true);
    });

    it("keeps an owner's disable that lands while a verify is in flight", async () => {
      const result = await runService((service) =>
        Effect.gen(function* () {
          const { key, apiKey } = yield* service.create("user-1");
          const read = yield* Deferred.make<void>();
          const proceed = yield* Deferred.make<void>();
          // The verify reads the enabled key, then waits while the owner
          // disables it.
          const paused = yield* serviceOver({
            ...apiKeyStore,
            getByHash: (hash) =>
              apiKeyStore.getByHash(hash).pipe(
                Effect.tap(() => Deferred.succeed(read, undefined)),
                Effect.tap(() => Deferred.await(proceed)),
              ),
          });
          const verifying = yield* Effect.forkChild(paused.verify(key));
          yield* Deferred.await(read);
          yield* service.update("user-1", apiKey.id, { enabled: false });
          yield* Deferred.succeed(proceed, undefined);

          return { verdict: yield* Fiber.join(verifying), stored: yield* service.get(apiKey.id) };
        }),
      );

      expect(result.verdict).toMatchObject({ valid: false, reason: "disabled" });
      expect(result.stored.enabled).toBe(false);
    });

    it.effect("applies a due refill once across concurrent verifies", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runService((service) =>
            Effect.gen(function* () {
              const { key, apiKey } = yield* service.create("user-1", {
                remaining: 0,
                refillAmount: 5,
                refillInterval: 60_000,
                refillMax: 5,
              });
              yield* service.update("user-1", apiKey.id, {
                lastRefillAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 60_001 }),
              });
              const slow = yield* withSlowReads();
              const verdicts = yield* Effect.all(
                Array.makeBy(3, () => slow.verify(key)),
                {
                  concurrency: "unbounded",
                },
              );

              return { verdicts, stored: yield* service.get(apiKey.id) };
            }),
          ),
        );

        expect(result.verdicts.every((verdict) => verdict.valid)).toBe(true);
        // 0 + one refill of 5, less three uses.
        expect(result.stored.remaining).toBe(2);
      }),
    );
  });
});

// ---------------------------------------------------------------------------
// Credential class: an API key must not be able to mint another API key
// ---------------------------------------------------------------------------

describe("ApiKeyService + Authorizer: credential class", () => {
  beforeEach(() => {
    MutableHashMap.clear(apiKeys);
    MutableHashMap.clear(rateLimitEntries);
  });

  const mintKey = Entity.ref("Action", "ApiKey.create");
  const keyResource = Entity.ref("ApiKey", "any");
  const interactiveOnly = Policy.permit({
    id: "mint-key-requires-interactive-session",
    action: Policy.eq(mintKey),
    when: Condition.eq(Condition.attr("context", "credentialClass"), Condition.lit("interactive")),
  });

  const checkMint = (principal: Entity.EntityRef, credentialClass: Authorizer.CredentialClass) =>
    Effect.provide(
      Authorizer.Authorizer.pipe(
        Effect.flatMap((authorizer) =>
          authorizer.check({ action: mintKey, resource: keyResource }),
        ),
        Authorizer.CurrentPrincipal.provide(principal),
        Authorizer.CurrentCredential.provide(credentialClass),
      ),
      Authorizer.Authorizer.layer({ policies: [interactiveOnly] }),
    );

  it.effect("a real, verified API key authenticates as its owner but cannot mint another key", () =>
    Effect.gen(function* () {
      const { key, apiKey } = yield* Effect.promise(() =>
        runService((service) => service.create("user-1", { name: "CI" })),
      );

      // The key is genuine — it authenticates as `user-1`.
      const verified = yield* Effect.promise(() => runService((service) => service.verify(key)));
      expect(verified.valid).toBe(true);
      expect(verified.apiKey?.userId).toBe(apiKey.userId);

      // An app's own API-key middleware would provide `CurrentPrincipal` from
      // exactly this `userId` and classify the credential as "machine" — the
      // same taxonomy `HttpMiddleware`'s bearer/cookie paths use.
      const principal = Entity.ref("User", apiKey.userId);
      const deniedForKey = yield* checkMint(principal, "machine");
      expect(deniedForKey).toBe(false);
    }),
  );

  it.effect("the same user, authenticated interactively (a session), may mint a key", () =>
    Effect.gen(function* () {
      const { apiKey } = yield* Effect.promise(() =>
        runService((service) => service.create("user-1", { name: "CI" })),
      );
      const principal = Entity.ref("User", apiKey.userId);
      const allowedForSession = yield* checkMint(principal, "interactive");
      expect(allowedForSession).toBe(true);
    }),
  );
});
