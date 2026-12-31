import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { Hooks, type AuthenticateAttempt, type HookError } from "../Hooks.ts";
import {
  AccountLockoutPlugin,
  AccountLockoutStore,
  memoryAccountLockoutStore,
  type AccountLockoutConfig,
  type AccountLockoutRecord,
} from "./AccountLockout.ts";
import { AccountLockedError, AuthError } from "../Errors.ts";
import type * as Types from "../Types.ts";
import { definedKeys } from "../DefinedKeys.ts";

/** A password attempt by email, resolved to `userId` when one is given. */
const byEmail = (email: string, userId?: string): AuthenticateAttempt => ({
  method: "email-password",
  identifier: { type: "email", value: email },
  ...definedKeys({ userId }),
});

const session = (userId: string, attributes: Types.Attributes = {}): Types.Session => {
  const now = DateTime.nowUnsafe();
  return {
    id: "raw-token",
    userId,
    expiresAt: now,
    createdAt: now,
    lastActivityAt: now,
    attributes,
  };
};

interface Harness {
  readonly records: MutableHashMap.MutableHashMap<string, AccountLockoutRecord>;
  readonly attempt: (attempt: AuthenticateAttempt) => Promise<AuthenticateAttempt>;
  readonly attemptResult: (
    attempt: AuthenticateAttempt,
  ) => Promise<AuthenticateAttempt | HookError>;
  readonly sessionIssued: (userId: string, attributes?: Types.Attributes) => Promise<Types.Session>;
  readonly failures: (key: string) => Option.Option<number>;
}

const makeHarness = (
  config?: AccountLockoutConfig,
  storeOverride?: typeof AccountLockoutStore.Service,
): Harness => {
  const records = MutableHashMap.empty<string, AccountLockoutRecord>();
  const store = storeOverride ?? memoryAccountLockoutStore(records);

  const layer = AccountLockoutPlugin(config).pipe(
    Layer.provide(Hooks.Default),
    Layer.provide(Layer.succeed(AccountLockoutStore)(store)),
  );

  const drive = <A, E>(transform: (hooks: typeof Hooks.Service) => Effect.Effect<A, E>) =>
    Effect.runPromise(
      Effect.gen(function* () {
        const hooks = yield* Hooks;
        return yield* transform(hooks);
      }).pipe(Effect.provide(layer)),
    );

  return {
    records,
    attempt: (attempt) => drive((hooks) => hooks.beforeAuthenticate(attempt)),
    attemptResult: (attempt) =>
      drive((hooks) =>
        Effect.catch(hooks.beforeAuthenticate(attempt), (hookError) => Effect.succeed(hookError)),
      ),
    sessionIssued: (userId, attributes) =>
      drive((hooks) => hooks.afterCreateSession(session(userId, attributes))),
    failures: (key) => Option.map(MutableHashMap.get(records, key), (record) => record.failures),
  };
};

describe("AccountLockoutPlugin", () => {
  it.effect("lets at most maxAttempts of a concurrent burst through", () =>
    Effect.gen(function* () {
      const records = MutableHashMap.empty<string, AccountLockoutRecord>();
      const inner = memoryAccountLockoutStore(records);
      // Reads that yield, as a database round trip does: every attempt of the
      // burst reads the counter before any of them registers.
      const harness = makeHarness(
        { maxAttempts: 3, lockoutDuration: 60_000 },
        {
          ...inner,
          get: (key) => Effect.tap(inner.get(key), () => Effect.yieldNow),
        },
      );
      const results = yield* Effect.promise(() =>
        Promise.all(
          globalThis.Array.from({ length: 10 }, () =>
            harness.attemptResult(byEmail("user@example.com")),
          ),
        ),
      );
      expect(results.filter((result) => result instanceof AccountLockedError)).toHaveLength(7);
    }),
  );

  it.effect("locks the handle after maxAttempts attempts", () =>
    Effect.gen(function* () {
      const harness = makeHarness({ maxAttempts: 3, lockoutDuration: 60_000 });

      // The first three attempts pass through the hook (the credential check
      // happens downstream); the counter climbs to the limit.
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com")));
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com")));
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com")));

      // The next attempt is short-circuited while locked.
      const blocked = yield* Effect.promise(() =>
        harness.attemptResult(byEmail("user@example.com")),
      );
      expect(blocked).toBeInstanceOf(AccountLockedError);
    }),
  );

  it.effect("reports the time left on the lock as a Duration", () =>
    Effect.gen(function* () {
      const harness = makeHarness({ maxAttempts: 1, lockoutDuration: 60_000 });
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com")));

      const blocked = yield* Effect.promise(() =>
        harness.attemptResult(byEmail("user@example.com")),
      );
      assert(blocked instanceof AccountLockedError, "the handle is locked");
      assert(blocked.retryAfter !== undefined, "the lock reports its remaining time");
      expect(Duration.toMillis(blocked.retryAfter)).toBeGreaterThan(0);
      expect(Duration.toMillis(blocked.retryAfter)).toBeLessThanOrEqual(60_000);
    }),
  );

  it.effect("unlocks once the lockout window elapses", () =>
    Effect.gen(function* () {
      const harness = makeHarness({ maxAttempts: 2, lockoutDuration: 60_000 });
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com")));
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com")));
      expect(
        yield* Effect.promise(() => harness.attemptResult(byEmail("user@example.com"))),
      ).toBeInstanceOf(AccountLockedError);

      // Simulate the window elapsing by moving the lock into the past.
      const key = "lockout:email:user@example.com";
      const rec = Option.getOrUndefined(MutableHashMap.get(harness.records, key));
      assert(rec !== undefined, "the lock is recorded");

      MutableHashMap.set(harness.records, key, {
        ...rec,
        lockedUntil: DateTime.toEpochMillis(yield* DateTime.now) - 1,
      });

      // Now allowed again (counter reset to a fresh streak).
      const allowed = yield* Effect.promise(() =>
        harness.attemptResult(byEmail("user@example.com")),
      );
      expect(allowed).not.toBeInstanceOf(AccountLockedError);
      expect(harness.failures(key)).toEqual(Option.some(1));
    }),
  );

  it.effect(
    "keys a resolved handle on the user, so every handle of one account shares one count",
    () =>
      Effect.gen(function* () {
        const harness = makeHarness({ maxAttempts: 3, lockoutDuration: 60_000 });
        yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
        yield* Effect.promise(() =>
          harness.attempt({
            method: "username",
            identifier: { type: "username", value: "ada" },
            userId: "u1",
          }),
        );
        yield* Effect.promise(() =>
          harness.attempt({
            method: "username",
            identifier: { type: "username", value: "ada" },
            userId: "u1",
          }),
        );
        expect(harness.failures("lockout:user:u1")).toEqual(Option.some(3));

        // Switching handles buys no fresh attempts.
        const blocked = yield* Effect.promise(() =>
          harness.attemptResult({
            method: "username",
            identifier: { type: "username", value: "ada" },
            userId: "u1",
          }),
        );
        expect(blocked).toBeInstanceOf(AccountLockedError);
      }),
  );

  it.effect("neither counts nor refuses a passkey attempt, even on a locked account", () =>
    Effect.gen(function* () {
      const harness = makeHarness({ maxAttempts: 2, lockoutDuration: 60_000 });
      const passkey: AuthenticateAttempt = {
        method: "passkey",
        identifier: { type: "user", value: "u1" },
        userId: "u1",
      };
      const attempts = globalThis.Array.from({ length: 5 }, () => passkey);
      expect(
        yield* Effect.promise(() =>
          Promise.all(attempts.map((attempt) => harness.attemptResult(attempt))),
        ),
      ).toEqual(attempts);
      expect(harness.failures("lockout:user:u1")).toEqual(Option.none());

      // Lock the account with passwords; a passkey still gets through.
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
      expect(
        yield* Effect.promise(() => harness.attemptResult(byEmail("user@example.com", "u1"))),
      ).toBeInstanceOf(AccountLockedError);
      expect(yield* Effect.promise(() => harness.attemptResult(passkey))).toEqual(passkey);
    }),
  );

  it.effect("neither counts nor refuses a possession proof (one-time code, magic link)", () =>
    Effect.gen(function* () {
      const harness = makeHarness({ maxAttempts: 2, lockoutDuration: 60_000 });
      const proofs: ReadonlyArray<AuthenticateAttempt> = [
        {
          method: "email-otp",
          identifier: { type: "email", value: "user@example.com" },
          userId: "u1",
        },
        { method: "phone-otp", identifier: { type: "phone", value: "+15550100" }, userId: "u1" },
        {
          method: "magic-link",
          identifier: { type: "email", value: "user@example.com" },
          userId: "u1",
        },
      ];
      // Not counted: a run of them never locks the account.
      yield* Effect.promise(() =>
        Promise.all([...proofs, ...proofs].map((proof) => harness.attempt(proof))),
      );
      expect(harness.failures("lockout:user:u1")).toEqual(Option.none());

      // Not refused: with the account locked by password attempts, each still passes.
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
      expect(
        yield* Effect.promise(() => harness.attemptResult(byEmail("user@example.com", "u1"))),
      ).toBeInstanceOf(AccountLockedError);
      expect(
        yield* Effect.promise(() =>
          Promise.all(proofs.map((proof) => harness.attemptResult(proof))),
        ),
      ).toEqual(proofs);
      // ...and the lock on the password methods stands: two attempts, and the
      // refused third that set it (the lock is counted, not read).
      expect(harness.failures("lockout:user:u1")).toEqual(Option.some(3));
    }),
  );

  it.effect("lets an unkeyed attempt through without counting it", () =>
    Effect.gen(function* () {
      const harness = makeHarness({ maxAttempts: 1, lockoutDuration: 60_000 });
      const unkeyed: AuthenticateAttempt = { method: "second-factor" };
      expect(yield* Effect.promise(() => harness.attemptResult(unkeyed))).toEqual(unkeyed);
      expect(yield* Effect.promise(() => harness.attemptResult({ method: "passkey" }))).toEqual({
        method: "passkey",
      });
      expect(MutableHashMap.size(harness.records)).toBe(0);
    }),
  );

  it.effect("an impersonation session leaves the target's counts standing", () =>
    Effect.gen(function* () {
      const harness = makeHarness({ maxAttempts: 3, lockoutDuration: 60_000 });
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
      yield* Effect.promise(() => harness.sessionIssued("u1", { impersonatedBy: "admin-1" }));
      expect(harness.failures("lockout:user:u1")).toEqual(Option.some(2));

      // A session the user earned clears them.
      yield* Effect.promise(() => harness.sessionIssued("u1"));
      expect(harness.failures("lockout:user:u1")).toEqual(Option.none());
    }),
  );

  it.effect("resets the counts only when a session is issued for the user", () =>
    Effect.gen(function* () {
      const harness = makeHarness({ maxAttempts: 3, lockoutDuration: 60_000 });
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
      yield* Effect.promise(() =>
        harness.attempt({
          method: "second-factor",
          identifier: { type: "user", value: "u1" },
          userId: "u1",
        }),
      );
      expect(harness.failures("lockout:user:u1")).toEqual(Option.some(2));
      expect(harness.failures("lockout:second-factor:user:u1")).toEqual(Option.some(1));

      yield* Effect.promise(() => harness.sessionIssued("u1"));
      expect(MutableHashMap.has(harness.records, "lockout:user:u1")).toBe(false);
      expect(MutableHashMap.has(harness.records, "lockout:second-factor:user:u1")).toBe(false);

      // A fresh streak starts from zero, so the account is nowhere near locked.
      yield* Effect.promise(() => harness.attempt(byEmail("user@example.com", "u1")));
      expect(harness.failures("lockout:user:u1")).toEqual(Option.some(1));
    }),
  );

  it.effect(
    "counts second-factor redemptions per user across challenges, apart from first-factor attempts",
    () =>
      Effect.gen(function* () {
        const harness = makeHarness({
          maxAttempts: 5,
          maxSecondFactorAttempts: 2,
          lockoutDuration: 60_000,
        });
        const secondFactor: AuthenticateAttempt = {
          method: "second-factor",
          identifier: { type: "user", value: "u1" },
          userId: "u1",
        };
        yield* Effect.promise(() => harness.attempt(secondFactor));
        yield* Effect.promise(() => harness.attempt(secondFactor));

        const blocked = yield* Effect.promise(() => harness.attemptResult(secondFactor));
        assert(blocked instanceof AccountLockedError, "second-factor redemption is locked");
        expect(blocked.message).toMatch(/Second-factor/);

        // The first factor has a count of its own and stays open.
        expect(
          yield* Effect.promise(() => harness.attemptResult(byEmail("user@example.com", "u1"))),
        ).not.toBeInstanceOf(AccountLockedError);
      }),
  );

  it.effect("concurrent attempts do not lose increments (atomic registerAttempt)", () =>
    Effect.gen(function* () {
      const records = MutableHashMap.empty<string, AccountLockoutRecord>();
      const store = memoryAccountLockoutStore(records);
      const options = {
        maxAttempts: 100,
        lockoutDurationMs: 60_000,
        now: DateTime.toEpochMillis(yield* DateTime.now),
      };

      yield* Effect.all(
        globalThis.Array.from({ length: 25 }, () =>
          store.registerAttempt("lockout:burst", options),
        ),
        { concurrency: "unbounded" },
      );

      expect(Option.getOrUndefined(MutableHashMap.get(records, "lockout:burst"))?.failures).toBe(
        25,
      );
    }),
  );

  it.effect("registerAttempt does not increment or extend an active lock", () =>
    Effect.gen(function* () {
      const records = MutableHashMap.empty<string, AccountLockoutRecord>();
      const store = memoryAccountLockoutStore(records);
      const now = DateTime.toEpochMillis(yield* DateTime.now);
      MutableHashMap.set(records, "lockout:k", { failures: 5, lockedUntil: now + 60_000 });

      const result = yield* store.registerAttempt("lockout:k", {
        maxAttempts: 5,
        lockoutDurationMs: 60_000,
        now,
      });

      expect(result).toEqual({ failures: 5, lockedUntil: now + 60_000 });
    }),
  );

  it.effect("a delete failure after a session is issued is isolated (does not abort)", () =>
    Effect.gen(function* () {
      const records = MutableHashMap.empty<string, AccountLockoutRecord>();
      const flaky: typeof AccountLockoutStore.Service = {
        ...memoryAccountLockoutStore(records),
        delete: () => Effect.fail(new AuthError({ message: "store down" })),
      };
      const harness = makeHarness({ maxAttempts: 3, lockoutDuration: 60_000 }, flaky);

      // The tap swallows the store error; the new session flows on.
      const result = yield* Effect.promise(() => harness.sessionIssued("u1"));
      expect(result.userId).toBe("u1");
    }),
  );

  it.effect("fails closed by default when the store errors during beforeAuthenticate", () =>
    Effect.gen(function* () {
      const broken: typeof AccountLockoutStore.Service = {
        get: () => Effect.fail(new AuthError({ message: "store down" })),
        registerAttempt: () => Effect.fail(new AuthError({ message: "store down" })),
        delete: () => Effect.void,
      };
      const harness = makeHarness({ maxAttempts: 3, lockoutDuration: 60_000 }, broken);

      const result = yield* Effect.promise(() =>
        harness.attemptResult(byEmail("user@example.com")),
      );
      expect(result).toBeInstanceOf(AuthError);
    }),
  );

  it.effect("onStoreError: 'fail-open' lets the attempt proceed when the store errors", () =>
    Effect.gen(function* () {
      const broken: typeof AccountLockoutStore.Service = {
        get: () => Effect.fail(new AuthError({ message: "store down" })),
        registerAttempt: () => Effect.fail(new AuthError({ message: "store down" })),
        delete: () => Effect.void,
      };
      const harness = makeHarness(
        { maxAttempts: 3, lockoutDuration: 60_000, onStoreError: "fail-open" },
        broken,
      );

      const result = yield* Effect.promise(() =>
        harness.attemptResult(byEmail("user@example.com")),
      );
      expect(result).not.toBeInstanceOf(AuthError);
      expect(result).toEqual(byEmail("user@example.com"));
    }),
  );
});

const options = (now: number) => ({ maxAttempts: 2, lockoutDurationMs: 60_000, now });

describe("memoryAccountLockoutStore", () => {
  it("stays bounded: drops ended locks and idle counters once it grows, and keeps active locks", () => {
    const records = MutableHashMap.empty<string, AccountLockoutRecord>();
    const store = memoryAccountLockoutStore(records);
    const attemptEach = (prefix: string, count: number, now: number) =>
      Effect.forEach(
        Array.range(0, count - 1),
        (index) => store.registerAttempt(`${prefix}-${index}`, options(now)),
        { concurrency: 1, discard: true },
      );
    Effect.runSync(
      Effect.gen(function* () {
        yield* store.registerAttempt("locked", options(0));
        yield* store.registerAttempt("locked", options(120_000));
        yield* store.registerAttempt("locked", options(120_000));
        // One attempt each for a flood of identifiers, all long idle by the end.
        yield* attemptEach("flood", 1100, 0);
        // A second flood later doubles the map, and the attempt that does so
        // prunes the first.
        yield* attemptEach("late", 1000, 170_000);
      }),
    );
    expect(MutableHashMap.size(records)).toBeLessThanOrEqual(1001);
    expect(Option.isNone(MutableHashMap.get(records, "flood-0"))).toBe(true);
    expect(Option.getOrNull(MutableHashMap.get(records, "locked"))?.lockedUntil).toBe(180_000);
    expect(Option.isSome(MutableHashMap.get(records, "late-999"))).toBe(true);
  });
});
