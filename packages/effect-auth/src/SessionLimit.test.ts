import { describe, expect, it } from "vite-plus/test";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as DateTime from "effect/DateTime";
import { TestClock } from "effect/testing";
import { Hooks, makePlugin, type SessionEvictionEvent } from "./Hooks.ts";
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
) => {
  const table = memoryUserTable();
  MutableHashMap.set(table.users, ada.id, ada);
  const recorder = makePlugin({
    afterSessionEvicted: Hooks.tap((event: SessionEvictionEvent) =>
      Effect.sync(() => void evictions.push(event)),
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
  Effect.runPromiseExit(Effect.provide(Effect.asVoid(SessionService), layer));

const instant = (ms: number): Date => DateTime.toDateUtc(DateTime.makeUnsafe(ms));

const plannedSession = (id: string, createdAt: number): Types.Session => ({
  id,
  userId: ada.id,
  createdAt: instant(createdAt),
  lastActivityAt: instant(createdAt),
  expiresAt: instant(createdAt + 10_000),
  attributes: {},
});

describe("maxSessionsPerUser", () => {
  it("evicts the oldest session to make room, and reports it", async () => {
    const evictions: Array<SessionEvictionEvent> = [];
    const result = await Effect.runPromise(
      Effect.gen(function* () {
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
      }).pipe(Effect.provide(capped({ max: 2 }, evictions))),
    );
    expect(result.held).toEqual(result.expected);
    expect(evictions).toEqual([
      {
        userId: ada.id,
        sessionId: result.first,
        replacedBy: result.third,
        reason: "session-limit",
      },
    ]);
  });

  it("refuses a sign-in past the cap under the refuse policy, changing nothing", async () => {
    const result = await Effect.runPromise(
      Effect.gen(function* () {
        yield* signIn();
        yield* signIn();
        const refused = yield* Effect.flip(signIn());
        return { refused: refused._tag, held: (yield* held).length };
      }).pipe(Effect.provide(capped({ max: 2, policy: "refuse" }))),
    );
    expect(result).toEqual({ refused: "SessionLimitError", held: 2 });
  });

  it("does not count a session that has expired", async () => {
    const result = await Effect.runPromise(
      Effect.gen(function* () {
        yield* signIn();
        yield* TestClock.adjust(
          Duration.toMillis(defaultSessionConfig.sessionExpiresIn.activePeriod) + 1,
        );
        yield* signIn();
        return (yield* held).length;
      }).pipe(Effect.provide(capped({ max: 1, policy: "refuse" }))),
    );
    expect(result).toBe(2);
  });

  it("exempts machine and impersonation sessions by default, and caps each pool on its own when asked", async () => {
    const machine = { credentialClass: "machine" };
    const impersonation = { impersonatedBy: "admin-1" };
    const exempt = await Effect.runPromise(
      Effect.gen(function* () {
        yield* signIn();
        yield* signIn(machine);
        yield* signIn(machine);
        yield* signIn(impersonation);
        return (yield* held).length;
      }).pipe(Effect.provide(capped({ max: 1, policy: "refuse" }))),
    );
    expect(exempt).toBe(4);

    const pooled = await Effect.runPromise(
      Effect.gen(function* () {
        yield* signIn();
        yield* signIn(machine);
        const second = yield* Effect.flip(signIn(machine));
        yield* signIn(impersonation);
        return { second: second._tag, held: (yield* held).length };
      }).pipe(
        Effect.provide(
          capped({ max: 1, policy: "refuse", machine: "capped", impersonation: "capped" }),
        ),
      ),
    );
    expect(pooled).toEqual({ second: "SessionLimitError", held: 3 });
  });

  it("holds concurrent sign-ins to the cap", async () => {
    const result = await Effect.runPromise(
      Effect.gen(function* () {
        const outcomes = yield* Effect.all(
          Array.from({ length: 8 }, () => Effect.result(signIn())),
          { concurrency: "unbounded" },
        );
        return {
          held: (yield* held).length,
          issued: outcomes.filter(Result.isSuccess).length,
        };
      }).pipe(Effect.provide(capped({ max: 3, policy: "refuse" }))),
    );
    expect(result).toEqual({ held: 3, issued: 3 });
  });

  it("dies at build on a cap that is not a positive integer, or a store without createWithinLimit", async () => {
    const { createWithinLimit: _, ...plain } = memorySessionStore();
    expect(Exit.hasDies(await build(capped({ max: 0 })))).toBe(true);
    expect(Exit.hasDies(await build(capped({ max: 1.5 })))).toBe(true);
    expect(Exit.hasDies(await build(capped({ max: 1 }, [], plain)))).toBe(true);
  });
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
      Option.map(planSessionLimit(sessions, limit), (evicted) => evicted.map((s) => s.id)),
    ).toEqual(Option.some(["a", "b"]));
  });

  it("leaves out what `counts` rejects", () => {
    const sessions = [plannedSession("a", 1), plannedSession("b", 2)];
    expect(planSessionLimit(sessions, { ...limit, counts: (s) => s.id === "b" })).toEqual(
      Option.some([]),
    );
  });
});
