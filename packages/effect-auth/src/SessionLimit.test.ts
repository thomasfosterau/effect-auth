import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as DateTime from "effect/DateTime";
import * as TestClock from "effect/testing/TestClock";
import { Hooks, makePlugin, type SessionEvictionEvent, type SessionsEndedEvent } from "./Hooks.ts";
import { SessionService } from "./SessionService.ts";
import { planSessionLimit, SessionStore } from "./SessionStore.ts";
import { memorySessionStore, memoryUserStore, memoryUserTable } from "./testing/MemoryStores.ts";
import { defaultSessionConfig } from "./testing/ServiceLayers.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import { fixtureUser } from "./testing/Users.ts";
import type * as Types from "./Types.ts";
import { UserStore } from "./UserStore.ts";

const ada = fixtureUser();

/** `SessionService` capped by `limit`, recording every eviction in `evictions`. */
const capped = (
  limit: Types.SessionLimitConfig,
  evictions: Array<SessionEvictionEvent> = [],
  store: typeof SessionStore.Service = memorySessionStore(),
  ended: Array<SessionsEndedEvent> = [],
) => {
  const table = memoryUserTable();
  MutableHashMap.set(table.users, ada.id, ada);
  const recorder = makePlugin({
    afterSessionEvicted: Hooks.tap((event: SessionEvictionEvent) =>
      Effect.sync(() => void evictions.push(event)),
    ),
    afterSessionsEnded: Hooks.tap((event: SessionsEndedEvent) =>
      Effect.sync(() => void ended.push(event)),
    ),
  }).pipe(Layer.provide(Hooks.Unthrottled));
  return SessionService.layer({ ...defaultSessionConfig, maxSessionsPerUser: limit }).pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        Layer.succeed(SessionStore, store),
        Layer.succeed(UserStore, memoryUserStore(table)),
        recorder,
        testCryptoLayer,
        TestClock.layer(),
      ),
    ),
  );
};

const signIn = (attributes: Types.Attributes = {}) =>
  Effect.flatMap(SessionService, (sessions) => sessions.createSession(ada.id, attributes));

const held = Effect.flatMap(SessionStore, (store) => store.listByUserId(ada.id));

const build = (layer: Layer.Layer<SessionService>) =>
  Effect.exit(Effect.provide(Effect.asVoid(SessionService), layer));

const instant = (ms: number): DateTime.Utc => DateTime.makeUnsafe(ms);

const plannedSession = (id: string, createdAt: number): Types.Session => ({
  id,
  userId: ada.id,
  createdAt: instant(createdAt),
  lastActivityAt: instant(createdAt),
  expiresAt: instant(createdAt + 10_000),
  attributes: {},
});

describe("maxSessionsPerUser", () => {
  it.effect("evicts the oldest session to make room, and reports it", () =>
    Effect.gen(function* () {
      const evictions: Array<SessionEvictionEvent> = [];
      const result = yield* Effect.gen(function* () {
        const first = yield* signIn();
        yield* TestClock.adjust(1_000);
        const second = yield* signIn();
        yield* TestClock.adjust(1_000);
        const third = yield* signIn();

        return {
          first: first.session.id,
          third: third.session.id,
          held: (yield* held).map((session) => session.id).toSorted(),
          expected: [second.session.id, third.session.id].toSorted(),
        };
      }).pipe(Effect.provide(capped({ max: 2 }, evictions)));
      expect(result.held).toEqual(result.expected);
      expect(evictions).toEqual([
        {
          userId: ada.id,
          sessionId: result.first,
          replacedBy: result.third,
          reason: "session-limit",
        },
      ]);
    }),
  );

  it.effect("refuses a sign-in past the cap under the refuse policy, changing nothing", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        yield* signIn();
        yield* signIn();
        const refused = yield* Effect.flip(signIn());

        return { refused: refused._tag, held: (yield* held).length };
      }).pipe(Effect.provide(capped({ max: 2, policy: "refuse" })));
      expect(result).toEqual({ refused: "SessionLimitError", held: 2 });
    }),
  );

  it.effect("does not count a session that has expired", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        yield* signIn();
        yield* TestClock.adjust(
          Duration.toMillis(defaultSessionConfig.sessionExpiresIn.activePeriod) + 1,
        );
        yield* signIn();

        return (yield* held).length;
      }).pipe(Effect.provide(capped({ max: 1, policy: "refuse" })));
      expect(result).toBe(2);
    }),
  );

  it.effect(
    "exempts machine and impersonation sessions by default, and caps each pool on its own when asked",
    () =>
      Effect.gen(function* () {
        const machine = { credentialClass: "machine" };
        const impersonation = { impersonatedBy: "admin-1" };
        const exempt = yield* Effect.gen(function* () {
          yield* signIn();
          yield* signIn(machine);
          yield* signIn(machine);
          yield* signIn(impersonation);

          return (yield* held).length;
        }).pipe(Effect.provide(capped({ max: 1, policy: "refuse" })));
        expect(exempt).toBe(4);

        const pooled = yield* Effect.gen(function* () {
          yield* signIn();
          yield* signIn(machine);
          const second = yield* Effect.flip(signIn(machine));
          yield* signIn(impersonation);

          return { second: second._tag, held: (yield* held).length };
        }).pipe(
          Effect.provide(
            capped({ max: 1, policy: "refuse", machine: "capped", impersonation: "capped" }),
          ),
        );
        expect(pooled).toEqual({ second: "SessionLimitError", held: 3 });
      }),
  );

  it.effect("holds concurrent sign-ins to the cap", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        const outcomes = yield* Effect.all(
          Array.from({ length: 8 }, () => Effect.result(signIn())),
          { concurrency: "unbounded" },
        );

        return {
          held: (yield* held).length,
          issued: outcomes.filter(Result.isSuccess).length,
        };
      }).pipe(Effect.provide(capped({ max: 3, policy: "refuse" })));
      expect(result).toEqual({ held: 3, issued: 3 });
    }),
  );

  it.effect(
    "dies at build on a cap that is not a positive integer, or a store without createWithinLimit",
    () =>
      Effect.gen(function* () {
        const { createWithinLimit: _, ...plain } = memorySessionStore();
        expect(Exit.hasDies(yield* build(capped({ max: 0 })))).toBe(true);
        expect(Exit.hasDies(yield* build(capped({ max: 1.5 })))).toBe(true);
        expect(Exit.hasDies(yield* build(capped({ max: 1 }, [], plain)))).toBe(true);
      }),
  );
});

describe("planSessionLimit", () => {
  const limit = {
    max: 2,
    policy: "evictOldest" as const,
    counts: () => true,
    now: instant(0),
  };

  it("evicts by creation, then id, enough to leave room for one more", () => {
    const sessions = [plannedSession("c", 2), plannedSession("b", 1), plannedSession("a", 1)];
    expect(
      Option.map(planSessionLimit(sessions, limit), (evicted) => evicted.map((state) => state.id)),
    ).toEqual(Option.some(["a", "b"]));
  });

  it("leaves out what `counts` rejects", () => {
    const sessions = [plannedSession("a", 1), plannedSession("b", 2)];
    expect(planSessionLimit(sessions, { ...limit, counts: (state) => state.id === "b" })).toEqual(
      Option.some([]),
    );
  });
});

describe("afterSessionsEnded", () => {
  it.effect("reports each way the service ends a session, but not one that expires", () => {
    const ended: Array<SessionsEndedEvent> = [];
    return Effect.gen(function* () {
      const sessions = yield* SessionService;
      const evicted = yield* signIn();
      yield* TestClock.adjust("1 second");
      const other = yield* signIn();
      const kept = yield* signIn();
      yield* sessions.revokeOtherSessions(ada.id, kept.session.id);
      yield* sessions.revokeSessionById(ada.id, "unknown");
      yield* sessions.revokeSessionById(ada.id, kept.session.id);
      const signedOut = yield* signIn();
      yield* sessions.invalidateSession(signedOut.token);
      expect(ended).toEqual(
        [evicted, other, kept, signedOut].map(({ session }) => ({
          scope: "sessions",
          sessionIds: [session.id],
          userId: ada.id,
        })),
      );

      ended.length = 0;
      yield* sessions.invalidateUserSessions(ada.id);
      expect(ended).toEqual([{ scope: "user", userId: ada.id }]);

      const expiring = yield* signIn();
      yield* TestClock.adjust("60 days");
      expect((yield* Effect.flip(sessions.validateSession(expiring.token)))._tag).toBe(
        "SessionExpiredError",
      );
      expect(ended).toHaveLength(1);
    }).pipe(Effect.provide(capped({ max: 2 }, [], memorySessionStore(), ended)));
  });
});
