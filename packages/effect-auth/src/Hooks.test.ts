import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as TestClock from "effect/testing/TestClock";
import { type AuthenticateAttempt, Hooks, composePlugins, makePlugin } from "./Hooks.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import * as Errors from "./Errors.ts";
import type { AuthResult, SignInInput } from "./email/EmailPassword.ts";
import { EmailPasswordStore, type CreateUserInput } from "./email/EmailPassword.ts";
import * as EmailPassword from "./email/EmailPassword.ts";
import { IdentifierStore, memoryIdentifierStore, type Identifier } from "./Identifier.ts";
import { PasswordHasher } from "./password/Password.ts";
import * as Password from "./password/Password.ts";
import { make, SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import { UserStore } from "./UserStore.ts";
import {
  type RateLimitEntry,
  RateLimiter,
  RateLimitStore,
  type TokenBucketState,
} from "./RateLimit.ts";
import { RateLimitPlugin } from "./plugins/RateLimit.ts";
import type { Session, SessionConfig, User } from "./Types.ts";
import { memoryRateLimitStore, memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";

const signIn = (email: string): SignInInput => ({ email, password: "secret" });
const authResult: AuthResult = {
  user: {
    id: "user-1",
    createdAt: DateTime.nowUnsafe(),
    updatedAt: DateTime.nowUnsafe(),
    attributes: {},
  },
  identifier: { type: "email", value: "user-1@example.com" },
};

/** Run a program against a Hooks stack composed of the given plugin layers. */
const runWithPlugins = <A, E>(
  plugins: ReadonlyArray<Layer.Layer<Hooks, never, Hooks>>,
  program: Effect.Effect<A, E, Hooks>,
) => program.pipe(Effect.provide(composePlugins(plugins).pipe(Layer.provide(Hooks.Default))));

describe("Hooks - transform chaining", () => {
  const appendA = makePlugin({
    beforeSignIn: (input) => Effect.succeed({ ...input, email: `${input.email}-a` }),
  });
  const appendB = makePlugin({
    beforeSignIn: (input) => Effect.succeed({ ...input, email: `${input.email}-b` }),
  });

  it.effect("threads the value through plugins in array order (A then B)", () =>
    Effect.gen(function* () {
      const result = yield* runWithPlugins(
        [appendA, appendB],
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          return yield* hooks.beforeSignIn(signIn("x"));
        }),
      );

      expect(result.email).toBe("x-a-b");
    }),
  );

  it.effect("swapping plugin order changes the outcome (B then A)", () =>
    Effect.gen(function* () {
      const result = yield* runWithPlugins(
        [appendB, appendA],
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          return yield* hooks.beforeSignIn(signIn("x"));
        }),
      );

      expect(result.email).toBe("x-b-a");
    }),
  );
});

describe("Hooks - defaults", () => {
  it.effect("leaves unspecified hooks as no-op identity defaults", () =>
    Effect.gen(function* () {
      // Plugin only specifies beforeSignIn; afterSignIn must fall through untouched.
      const onlyBeforeSignIn = makePlugin({
        beforeSignIn: (input) => Effect.succeed({ ...input, email: `${input.email}!` }),
      });

      yield* runWithPlugins(
        [onlyBeforeSignIn],
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          const transformed = yield* hooks.beforeSignIn(signIn("x"));
          // afterSignIn was never provided -> identity, returns its input unchanged
          const observed = yield* hooks.afterSignIn(authResult);

          expect(transformed.email).toBe("x!");
          expect(observed).toBe(authResult);
        }),
      );
    }),
  );

  it.effect("an empty plugin stack behaves exactly like Hooks.Default", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        const hooks = yield* Hooks;
        return yield* hooks.beforeSignIn(signIn("untouched"));
      }).pipe(Effect.provide(composePlugins([]).pipe(Layer.provide(Hooks.Default))));

      expect(result.email).toBe("untouched");
    }),
  );
});

describe("Hooks - tap error handling", () => {
  it.effect("with isolateTaps, every tap fires even when one fails", () =>
    Effect.gen(function* () {
      const calls: Array<string> = [];

      const failingTap = makePlugin(
        {
          afterSignIn: Hooks.tap(() =>
            Effect.sync(() => {
              calls.push("a");
            }).pipe(Effect.andThen(Effect.fail(new Errors.AuthError({ message: "boom" })))),
          ),
        },
        { isolateTaps: true },
      );

      const recordingTap = makePlugin(
        {
          afterSignIn: Hooks.tap(() =>
            Effect.sync(() => {
              calls.push("b");
            }),
          ),
        },
        { isolateTaps: true },
      );

      const result = yield* runWithPlugins(
        [failingTap, recordingTap],
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          return yield* hooks.afterSignIn(authResult);
        }),
      );

      // Both taps ran in order despite the first failing (isolated),
      expect(calls).toEqual(["a", "b"]);
      // and the observed value was threaded through unchanged.
      expect(result).toBe(authResult);
    }),
  );

  it.effect("without isolateTaps, a failing after* tap aborts the hook call", () =>
    Effect.gen(function* () {
      const strictTap = makePlugin({
        afterSignIn: Hooks.tap(() => Effect.fail(new Errors.AuthError({ message: "nope" }))),
      });

      const result = yield* runWithPlugins(
        [strictTap],
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          return yield* Effect.result(hooks.afterSignIn(authResult));
        }),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("AuthError");
    }),
  );
});

describe("Hooks - before* transform isolation: isolateTaps must not swallow denies", () => {
  it.effect("before* deny propagates even when isolateTaps: true is set (primary bug fix)", () =>
    Effect.gen(function* () {
      // A plugin with isolateTaps:true that also defines a before* transform.
      // The before* failure must never be swallowed — doing so would silently
      // allow an operation that the plugin intended to deny (captcha / geo-block
      // / lockout semantics).
      const deny = makePlugin(
        {
          beforeSignIn: () =>
            Effect.fail(new Errors.RateLimitError({ message: "blocked", key: "k" })),
        },
        { isolateTaps: true },
      );

      const result = yield* runWithPlugins(
        [deny],
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          return yield* Effect.result(hooks.beforeSignIn(signIn("x")));
        }),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("RateLimitError");
    }),
  );

  it.effect("before* deny under isolateTaps: true blocks later plugins too", () =>
    Effect.gen(function* () {
      let laterRan = false;

      const deny = makePlugin(
        {
          beforeSignIn: () =>
            Effect.fail(new Errors.RateLimitError({ message: "blocked", key: "k" })),
        },
        { isolateTaps: true },
      );
      const later = makePlugin({
        beforeSignIn: (input) =>
          Effect.sync(() => {
            laterRan = true;
            return input;
          }),
      });

      const result = yield* runWithPlugins(
        [deny, later],
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          return yield* Effect.result(hooks.beforeSignIn(signIn("x")));
        }),
      );

      expect(result._tag).toBe("Failure");
      expect(laterRan).toBe(false);
    }),
  );
});

describe("Hooks - transform short-circuit", () => {
  it.effect("propagates a transform failure as a typed error (deny)", () =>
    Effect.gen(function* () {
      const deny = makePlugin({
        beforeSignIn: () =>
          Effect.fail(new Errors.RateLimitError({ message: "rate limited", key: "k" })),
      });

      const result = yield* runWithPlugins(
        [deny],
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          return yield* Effect.result(hooks.beforeSignIn(signIn("x")));
        }),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("RateLimitError");
    }),
  );

  it.effect("a failing earlier transform short-circuits before later ones run", () =>
    Effect.gen(function* () {
      let laterRan = false;

      const deny = makePlugin({
        beforeSignIn: () =>
          Effect.fail(new Errors.RateLimitError({ message: "rate limited", key: "k" })),
      });
      const later = makePlugin({
        beforeSignIn: (input) =>
          Effect.sync(() => {
            laterRan = true;
            return input;
          }),
      });

      // deny runs first; `later` must never run.
      const result = yield* runWithPlugins(
        [deny, later],
        Effect.gen(function* () {
          const hooks = yield* Hooks;
          return yield* Effect.result(hooks.beforeSignIn(signIn("x")));
        }),
      );

      expect(result._tag).toBe("Failure");
      expect(laterRan).toBe(false);
    }),
  );
});

const makeRateLimitStoreLayer = () => {
  const entries = MutableHashMap.empty<string, RateLimitEntry>();
  return Layer.succeed(RateLimitStore, {
    get: (key: string) => Effect.succeed(MutableHashMap.get(entries, key)),
    set: (key: string, entry: RateLimitEntry) =>
      Effect.sync(() => {
        MutableHashMap.set(entries, key, entry);
      }),
    takeToken: memoryRateLimitStore().takeToken,
    increment: (key: string, ttl: number) =>
      // Starts a new window when there is none or it has expired, as the
      // RateLimitStore contract requires.
      Effect.flatMap(Clock.currentTimeMillis, (now) =>
        Effect.sync(() => {
          const existing = Option.getOrUndefined(MutableHashMap.get(entries, key));
          const next: RateLimitEntry =
            existing === undefined || now >= existing.resetAt
              ? { key, count: 1, resetAt: now + ttl * 1000 }
              : { ...existing, count: existing.count + 1 };
          MutableHashMap.set(entries, key, next);
          return next.count;
        }),
      ),
    delete: (key: string) =>
      Effect.sync(() => {
        MutableHashMap.remove(entries, key);
      }),
  });
};

describe("RateLimitPlugin - dependency composition + short-circuit", () => {
  it.effect("allows attempts up to the limit, then fails with RateLimitError", () =>
    Effect.gen(function* () {
      // RateLimitPlugin declares its own deps: Layer<Hooks, never, Hooks | RateLimiter | RateLimitStore>.
      const layer = composePlugins([RateLimitPlugin]).pipe(
        Layer.provide(Hooks.Default),
        Layer.provide(RateLimiter.layer()),
        Layer.provide(makeRateLimitStoreLayer()),
      );

      const outcomes = yield* Effect.gen(function* () {
        const hooks = yield* Hooks;
        // login preset allows 5 requests per window.
        return yield* Effect.forEach(
          Array.range(1, 6),
          () =>
            Effect.result(
              hooks.beforeAuthenticate({
                method: "username",
                identifier: { type: "username", value: "rate" },
                userId: "u-rate",
              }),
            ).pipe(
              Effect.map(
                Result.match({
                  onSuccess: (): string => "ok",
                  onFailure: (failure) => failure._tag,
                }),
              ),
            ),
          { concurrency: 1 },
        );
      }).pipe(Effect.provide(layer));

      expect(outcomes.slice(0, 5)).toEqual(["ok", "ok", "ok", "ok", "ok"]);
      expect(outcomes[5]).toBe("RateLimitError");
    }),
  );
});

describe("Hooks - integration with EmailPasswordService", () => {
  it.effect("a beforeSignUp transform enriches the input the service consumes", () =>
    Effect.gen(function* () {
      const users = MutableHashMap.empty<string, User>();
      const identifierRecords = MutableHashMap.empty<string, Identifier>();
      const passwordHashes = MutableHashMap.empty<string, string>();
      const sessions = MutableHashMap.empty<string, Session>();

      const sessionStore = {
        create: (session: Session) =>
          Effect.sync(() => {
            MutableHashMap.set(sessions, session.id, session);
            return session;
          }),
        get: (sessionId: string) => Effect.sync(() => MutableHashMap.get(sessions, sessionId)),
        update: (session: Session) =>
          Effect.sync(() => {
            MutableHashMap.set(sessions, session.id, session);
            return session;
          }),
        setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
          memorySessionStore(sessions).setAttributes(sessionId, update),
        touch: (sessionId: string, touch: SessionTouch) =>
          memorySessionStore(sessions).touch(sessionId, touch),
        delete: (sessionId: string) =>
          Effect.sync(() => {
            MutableHashMap.remove(sessions, sessionId);
          }),
        deleteByUserId: (userId: string) =>
          Effect.sync(() => {
            MutableHashMap.forEach(sessions, (session, id) => {
              if (session.userId === userId) MutableHashMap.remove(sessions, id);
            });
          }),
        listByUserId: (userId: string) =>
          Effect.sync(() =>
            globalThis.Array.from(MutableHashMap.values(sessions)).filter(
              (session) => session.userId === userId,
            ),
          ),
      };

      const userStore = {
        get: (userId: string) => Effect.sync(() => MutableHashMap.get(users, userId)),
      };

      const emailPasswordStore = {
        createUser: ({ name, attributes }: CreateUserInput) =>
          Effect.sync(() => {
            const id = `user-${MutableHashMap.size(users) + 1}`;
            const user: User = {
              id,
              ...(name !== undefined && { name }),
              createdAt: DateTime.nowUnsafe(),
              updatedAt: DateTime.nowUnsafe(),
              attributes: attributes ?? {},
            };
            MutableHashMap.set(users, id, user);
            return { user, created: true };
          }),
        getPasswordHash: (userId: string) =>
          Effect.sync(() => MutableHashMap.get(passwordHashes, userId)),
        clearPasswordHash: (userId: string) =>
          Effect.sync(() => void MutableHashMap.remove(passwordHashes, userId)),
        setPasswordHash: (userId: string, hash: string) =>
          Effect.sync(() => {
            MutableHashMap.set(passwordHashes, userId, hash);
          }),
      };

      const sessionConfig: SessionConfig = {
        sessionExpiresIn: { activePeriod: 1000 * 60 * 60, idlePeriod: 1000 * 60 * 30 },
      };

      const sessionManager = yield* Effect.provide(
        make(sessionConfig),
        Context.merge(
          Context.merge(
            Context.make(SessionStore, sessionStore),
            Context.make(UserStore, userStore),
          ),
          PlatformCrypto.context(),
        ),
      ).pipe(Effect.provide(Hooks.Default));

      const testContext = Context.merge(
        Context.make(SessionService, sessionManager),
        Context.merge(
          Context.merge(
            Context.make(EmailPasswordStore, emailPasswordStore),
            Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
          ),
          Context.merge(
            Context.merge(
              Context.make(UserStore, userStore),
              Context.make(IdentifierStore, memoryIdentifierStore(identifierRecords)),
            ),
            PlatformCrypto.context(),
          ),
        ),
      );

      // A transform plugin that stamps an attribute onto the sign-up input.
      const enrich = makePlugin({
        beforeSignUp: (input) =>
          Effect.succeed({
            ...input,
            attributes: { ...input.attributes, enrichedByPlugin: true },
          }),
      });

      const result = yield* Effect.gen(function* () {
        const service = yield* EmailPassword.make();
        return yield* service.signUp({ email: "person@example.com", password: "strong-password" });
      }).pipe(
        Effect.provide(testContext),
        Effect.provide(composePlugins([enrich]).pipe(Layer.provide(Hooks.Default))),
      );

      // The attribute injected by the beforeSignUp hook reached the persisted user.
      expect(result.user.attributes.enrichedByPlugin).toBe(true);
    }),
  );
});

/** Fire `attempts` in order, answering `"ok"` or the tag each failed with. */
const fire = (attempts: ReadonlyArray<AuthenticateAttempt>) =>
  Effect.gen(function* () {
    const hooks = yield* Hooks;
    return yield* Effect.forEach(
      attempts,
      (attempt) =>
        Effect.match(hooks.beforeAuthenticate(attempt), {
          onSuccess: () => "ok",
          onFailure: (error) => error._tag,
        }),
      { concurrency: 1 },
    );
  });

const run = <A, E>(effect: Effect.Effect<A, E, Hooks>, base: Layer.Layer<Hooks> = Hooks.Default) =>
  effect.pipe(Effect.provide(Layer.merge(base, TestClock.layer())));

describe("the Hooks base's per-account token buckets", () => {
  const ada: AuthenticateAttempt = {
    method: "email-password",
    identifier: { type: "email", value: "ada@example.com" },
    userId: "u-ada",
  };

  const five = ["ok", "ok", "ok", "ok", "ok"];

  it.effect("grants five attempts per account, then one a minute, never a lockout", () =>
    Effect.gen(function* () {
      const result = yield* run(
        Effect.gen(function* () {
          const burst = yield* fire(Array.makeBy(7, () => ada));
          const hooks = yield* Hooks;
          const refused = yield* Effect.flip(hooks.beforeAuthenticate(ada));
          yield* TestClock.adjust("1 minute");
          const later = yield* fire([ada, ada]);

          return { burst, refused, later };
        }),
      );
      expect(result.burst).toEqual([...five, "RateLimitError", "RateLimitError"]);
      assert(result.refused._tag === "RateLimitError");
      expect(Duration.toMillis(result.refused.retryAfter ?? Duration.zero)).toBe(60_000);
      expect(result.later).toEqual(["ok", "RateLimitError"]);
    }),
  );

  it.effect(
    "shares one bucket across an account's handles, and keeps accounts and kinds apart",
    () =>
      Effect.gen(function* () {
        const byUsername: AuthenticateAttempt = {
          method: "username",
          identifier: { type: "username", value: "ada" },
          userId: "u-ada",
        };
        const grace: AuthenticateAttempt = { ...ada, userId: "u-grace" };
        const secondFactor: AuthenticateAttempt = {
          method: "second-factor",
          identifier: { type: "user", value: "u-ada" },
          userId: "u-ada",
        };
        const result = yield* run(
          fire([ada, ada, ada, byUsername, byUsername, byUsername, grace, secondFactor]),
        );
        expect(result).toEqual([...five, "RateLimitError", "ok", "ok"]);
      }),
  );

  it.effect("draws an unknown handle like a known one, and a one-time code per address", () =>
    Effect.gen(function* () {
      const unknown: AuthenticateAttempt = {
        method: "email-password",
        identifier: { type: "email", value: "nobody@example.com" },
      };
      // A code names the address; its owner's account does not join the key.
      const code: AuthenticateAttempt = {
        method: "email-otp",
        identifier: { type: "email", value: "ada@example.com" },
        userId: "u-ada",
      };
      const result = yield* run(
        Effect.gen(function* () {
          return {
            unknown: yield* fire(Array.makeBy(6, () => unknown)),
            code: yield* fire(Array.makeBy(6, () => code)),
            password: yield* fire([ada]),
          };
        }),
      );
      expect(result.unknown).toEqual([...five, "RateLimitError"]);
      expect(result.code).toEqual([...five, "RateLimitError"]);
      expect(result.password).toEqual(["ok"]);
    }),
  );

  it.effect("never draws a magic link, a passkey or an attempt that names no account", () =>
    Effect.gen(function* () {
      const result = yield* run(
        fire([
          ...Array.makeBy(6, (): AuthenticateAttempt => ({ method: "magic-link" })),
          ...Array.makeBy(6, (): AuthenticateAttempt => ({
            method: "passkey",
            identifier: { type: "user", value: "u-ada" },
            userId: "u-ada",
          })),
          ...Array.makeBy(6, (): AuthenticateAttempt => ({ method: "second-factor" })),
        ]),
      );
      expect(result).toEqual(Array.makeBy(18, () => "ok"));
    }),
  );

  it.effect("turns a bucket off with false, and draws nothing from Hooks.Unthrottled", () =>
    Effect.gen(function* () {
      const configured = yield* run(
        fire(Array.makeBy(7, () => ada)),
        Hooks.layer({ password: false }),
      );
      const unthrottled = yield* run(fire(Array.makeBy(7, () => ada)), Hooks.Unthrottled);
      expect(configured).toEqual(Array.makeBy(7, () => "ok"));
      expect(unthrottled).toEqual(Array.makeBy(7, () => "ok"));
    }),
  );

  it.effect("keeps its buckets in the RateLimiter's store with layerRateLimited", () =>
    Effect.gen(function* () {
      const buckets = MutableHashMap.empty<string, TokenBucketState>();
      const limiter = RateLimiter.layer().pipe(
        Layer.provide(Layer.succeed(RateLimitStore, memoryRateLimitStore(undefined, buckets))),
      );
      const result = yield* run(
        fire(Array.makeBy(6, () => ada)),
        Hooks.layerRateLimited().pipe(Layer.provide(limiter)),
      );
      expect(result).toEqual([...five, "RateLimitError"]);
      expect(MutableHashMap.has(buckets, "authenticate:password:user:u-ada")).toBe(true);
    }),
  );
});
