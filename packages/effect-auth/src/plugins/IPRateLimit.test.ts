import { describe, it, expect } from "vite-plus/test";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { ClientIP } from "../ClientIP.ts";
import { Hooks } from "../Hooks.ts";
import type { AuthenticateAttempt } from "../Hooks.ts";
import type { SignUpInput } from "../email/EmailPassword.ts";
import { RateLimitError } from "../Errors.ts";
import { RateLimiter, RateLimitStore, type RateLimitEntry } from "../RateLimit.ts";
import { IPRateLimitPlugin } from "./IPRateLimit.ts";
import { memoryRateLimitStore } from "../testing/MemoryStores.ts";

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

/** In-memory rate-limit store backed by a simple Map (pass one to inspect it). */
const makeMemStore = (
  store: MutableHashMap.MutableHashMap<string, RateLimitEntry> = MutableHashMap.empty(),
): typeof RateLimitStore.Service => {
  return {
    get: (key) => Effect.succeed(MutableHashMap.get(store, key)),
    set: (key, entry) =>
      Effect.sync(() => {
        MutableHashMap.set(store, key, entry);
      }),
    takeToken: memoryRateLimitStore().takeToken,
    increment: (key, ttlSec) =>
      Effect.sync(() => {
        const now = DateTime.toEpochMillis(DateTime.nowUnsafe());
        const existing = Option.getOrUndefined(MutableHashMap.get(store, key));
        if (!existing || now >= existing.resetAt) {
          const entry: RateLimitEntry = { key, count: 1, resetAt: now + ttlSec * 1000 };
          MutableHashMap.set(store, key, entry);
          return 1;
        }
        const updated = { ...existing, count: existing.count + 1 };
        MutableHashMap.set(store, key, updated);
        return updated.count;
      }),
    delete: (key) =>
      Effect.sync(() => {
        MutableHashMap.remove(store, key);
      }),
  };
};

/**
 * Build the Hooks layer (without ClientIP — that is provided per-call at
 * runtime, mirroring what the HTTP middleware does).
 */
const makeHooksLayer = (
  cfg?: Parameters<typeof IPRateLimitPlugin>[0],
  entries?: MutableHashMap.MutableHashMap<string, RateLimitEntry>,
) => {
  const storeImpl = makeMemStore(entries);
  const storeLayer = Layer.succeed(RateLimitStore, storeImpl);
  const limiterLayer = RateLimiter.layer().pipe(Layer.provide(storeLayer));
  return IPRateLimitPlugin(cfg).pipe(
    // The IP limit alone: the base's per-account buckets would refuse first.
    Layer.provide(Hooks.Unthrottled),
    Layer.provide(limiterLayer),
    Layer.provide(storeLayer),
  );
};

const signIn: AuthenticateAttempt = {
  method: "email-password",
  identifier: { type: "email", value: "u@example.com" },
};
const signUp: SignUpInput = { email: "u@example.com", password: "pw" };

/**
 * Invoke `hooks.beforeAuthenticate` with a specific IP in scope.
 * `Effect.provideService(ClientIP, { ip })` simulates what the HTTP middleware
 * does per-request so `Effect.serviceOption(ClientIP)` finds the value.
 */
const callSignIn = (ip: Option.Option<string>) =>
  Effect.gen(function* () {
    const hooks = yield* Hooks;
    return yield* hooks.beforeAuthenticate(signIn).pipe(
      Effect.provideService(ClientIP, { ip }),
      Effect.map(() => "ok" as const),
      Effect.catchTags({
        RateLimitError: () => Effect.succeed("limited" as const),
        AuthError: () => Effect.succeed("ok" as const),
      }),
    );
  });

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe("IPRateLimitPlugin", () => {
  it("allows requests within the limit", () =>
    Effect.runPromise(
      // Default sign-in limit: 5 per 15 min
      Effect.forEach(
        Array.makeBy(5, () => Option.some("1.2.3.4")),
        (ip) => callSignIn(ip).pipe(Effect.map((result) => expect(result).toBe("ok"))),
        { concurrency: 1, discard: true },
      ).pipe(Effect.provide(makeHooksLayer())),
    ));

  it("blocks after exceeding the limit", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        yield* Effect.forEach(
          Array.makeBy(5, () => Option.some("5.6.7.8")),
          (ip) => callSignIn(ip).pipe(Effect.map((result) => expect(result).toBe("ok"))),
          { concurrency: 1, discard: true },
        );
        // 6th and 7th attempts should be blocked
        expect(yield* callSignIn(Option.some("5.6.7.8"))).toBe("limited");
        expect(yield* callSignIn(Option.some("5.6.7.8"))).toBe("limited");
      }).pipe(Effect.provide(makeHooksLayer())),
    ));

  it("refuses every request whose ClientIP carries no address, and counts none of them", () => {
    const entries = MutableHashMap.empty<string, RateLimitEntry>();
    return Effect.runPromise(
      Effect.gen(function* () {
        // Ten address-less sign-ins: each is refused, none is let through unlimited
        // or counted under a bucket that other callers share.
        yield* Effect.forEach(
          Array.makeBy(10, () => Option.none<string>()),
          (ip) => callSignIn(ip).pipe(Effect.map((result) => expect(result).toBe("limited"))),
          { concurrency: 1, discard: true },
        );
        const hooks = yield* Hooks;
        const err = yield* Effect.flip(
          hooks
            .beforeAuthenticate(signIn)
            .pipe(Effect.provideService(ClientIP, { ip: Option.none() })),
        );
        expect(err).toBeInstanceOf(RateLimitError);
        expect(err).toMatchObject({ key: "ip:signin" });
        // None of the refusals touched the store.
        expect(Array.fromIterable(MutableHashMap.keys(entries))).toEqual([]);
        // A visitor with an address is still keyed on their own budget.
        expect(yield* callSignIn(Option.some("198.51.100.4"))).toBe("ok");
        expect(Array.fromIterable(MutableHashMap.keys(entries))).toEqual([
          "ip:signin:198.51.100.4",
        ]);
      }).pipe(Effect.provide(makeHooksLayer(undefined, entries))),
    );
  });

  it("refuses every request when the ClientIP service is absent (a hook run outside HTTP)", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        // No ClientIP service: there is no address to key on, so each hook is
        // refused, never let through unlimited.
        const hooks = yield* Hooks;
        yield* Effect.forEach(
          [
            Effect.asVoid(hooks.beforeAuthenticate(signIn)),
            Effect.asVoid(hooks.beforeSignUp(signUp)),
            Effect.asVoid(hooks.beforeRequestPasswordReset({ email: signUp.email })),
          ],
          (run) =>
            Effect.flip(run).pipe(
              Effect.map((err) => {
                expect(err).toBeInstanceOf(RateLimitError);
                expect(err.message).toBe(
                  "No ClientIP service in scope; this request cannot be rate limited",
                );
              }),
            ),
          { concurrency: 1, discard: true },
        );
      }).pipe(Effect.provide(makeHooksLayer())),
    ));

  it("counts passkey attempts, which the account lock exempts, against the IP limit", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        const hooks = yield* Hooks;
        const passkey: AuthenticateAttempt = {
          method: "passkey",
          identifier: { type: "user", value: "u1" },
          userId: "u1",
        };
        const attempt = hooks.beforeAuthenticate(passkey).pipe(
          Effect.provideService(ClientIP, { ip: Option.some("9.9.9.9") }),
          Effect.map(() => "ok" as const),
          Effect.catchTag("RateLimitError", () => Effect.succeed("limited" as const)),
        );
        const results = yield* Effect.forEach(
          Array.makeBy(6, () => attempt),
          (run) => run,
          {
            concurrency: 1,
          },
        );
        expect(results).toStrictEqual(["ok", "ok", "ok", "ok", "ok", "limited"]);
      }).pipe(Effect.provide(makeHooksLayer())),
    ));

  it("limits different IPs independently", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        // Exhaust ip1's limit (5 requests)
        yield* Effect.forEach(
          Array.makeBy(5, () => Option.some("10.0.0.1")),
          callSignIn,
          {
            concurrency: 1,
            discard: true,
          },
        );
        // ip1 is now limited, ip2 is not
        expect(yield* callSignIn(Option.some("10.0.0.1"))).toBe("limited");
        expect(yield* callSignIn(Option.some("10.0.0.2"))).toBe("ok");
      }).pipe(Effect.provide(makeHooksLayer())),
    ));

  it("fails with RateLimitError when limit exceeded", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        const hooks = yield* Hooks;

        // Exhaust the limit
        yield* Effect.forEach(
          Array.makeBy(5, () => signIn),
          (input) =>
            hooks
              .beforeAuthenticate(input)
              .pipe(Effect.provideService(ClientIP, { ip: Option.some("9.9.9.9") }), Effect.ignore),
          { concurrency: 1, discard: true },
        );

        // 6th attempt should fail with RateLimitError
        const err = yield* Effect.flip(
          hooks
            .beforeAuthenticate(signIn)
            .pipe(Effect.provideService(ClientIP, { ip: Option.some("9.9.9.9") })),
        );

        expect(err).toBeInstanceOf(RateLimitError);
      }).pipe(Effect.provide(makeHooksLayer())),
    ));

  it("applies custom rate limit config", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        // Custom: only 2 sign-in attempts allowed
        const call = callSignIn(Option.some("3.3.3.3"));
        expect(yield* call).toBe("ok");
        expect(yield* call).toBe("ok");
        expect(yield* call).toBe("limited"); // 3rd attempt exceeds limit of 2
      }).pipe(
        Effect.provide(makeHooksLayer({ signIn: { maxRequests: 2, window: 60 * 60 * 1000 } })),
      ),
    ));

  it("keys IPv6 clients on their /64 by default, so one block shares one budget", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        // 14 addresses in 2001:db8:1:1::/64: only the first 5 pass.
        const results = yield* Effect.forEach(
          Array.makeBy(14, (index) => Option.some(`2001:db8:1:1::${index.toString(16)}`)),
          callSignIn,
          { concurrency: 1 },
        );
        expect(results.filter((result) => result === "ok")).toHaveLength(5);
        // Another /64 has its own budget.
        expect(yield* callSignIn(Option.some("2001:db8:1:2::1"))).toBe("ok");
      }).pipe(Effect.provide(makeHooksLayer())),
    ));

  it("groups IPv6 clients by a configured prefix length", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        yield* Effect.forEach(
          Array.makeBy(5, (index) => Option.some(`2001:db8:1:${(index + 1).toString(16)}::1`)),
          callSignIn,
          { concurrency: 1, discard: true },
        );
        // A different /64 in the same /56 is limited too.
        expect(yield* callSignIn(Option.some("2001:db8:1:ff::1"))).toBe("limited");
        expect(yield* callSignIn(Option.some("2001:db8:1:100::1"))).toBe("ok");
      }).pipe(Effect.provide(makeHooksLayer({ ipv6PrefixLength: 56 }))),
    ));

  it("keys each IPv6 address on its own with a prefix length of 128", () =>
    Effect.runPromise(
      Effect.gen(function* () {
        yield* Effect.forEach(
          Array.makeBy(5, () => Option.some("2001:db8::1")),
          callSignIn,
          {
            concurrency: 1,
            discard: true,
          },
        );
        expect(yield* callSignIn(Option.some("2001:db8::1"))).toBe("limited");
        expect(yield* callSignIn(Option.some("2001:db8::2"))).toBe("ok");
      }).pipe(Effect.provide(makeHooksLayer({ ipv6PrefixLength: 128 }))),
    ));

  it.each([0, 129, 64.5, Number.NaN])("refuses an ipv6PrefixLength of %s at layer build", (count) =>
    Effect.runPromise(
      Effect.gen(function* () {
        const exit = yield* Effect.exit(
          Effect.scoped(Layer.build(makeHooksLayer({ ipv6PrefixLength: count }))),
        );
        expect(exit._tag).toBe("Failure");
        expect(String(exit)).toContain("RateLimiterConfigError");
      }),
    ),
  );
});
