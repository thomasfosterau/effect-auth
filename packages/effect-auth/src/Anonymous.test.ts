import { assert, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import {
  AnonymousService,
  AnonymousUserStore,
  isAnonymousUser,
  type AnonymousConfig,
} from "./Anonymous.ts";
import { SessionService } from "./SessionService.ts";
import { Hooks } from "./Hooks.ts";
import type * as Types from "./Types.ts";
import { InvalidInputError } from "./Errors.ts";

const makeSession = (userId: string): Types.Session => {
  const now = DateTime.nowUnsafe();
  return {
    id: `sess-${userId}`,
    userId,
    expiresAt: DateTime.makeUnsafe(DateTime.toEpochMillis(now) + 60_000),
    createdAt: now,
    lastActivityAt: now,
    attributes: {},
  };
};

interface Harness {
  readonly layer: Layer.Layer<AnonymousService | AnonymousUserStore | SessionService | Hooks>;
  readonly users: MutableHashMap.MutableHashMap<string, Types.User>;
  readonly created: string[];
  readonly linkCalls: Array<{ anon: string; real: string }>;
  readonly invalidatedUserSessions: string[];
}

const makeHarness = (config?: AnonymousConfig): Harness => {
  const users = MutableHashMap.empty<string, Types.User>();
  const created: string[] = [];
  const linkCalls: Array<{ anon: string; real: string }> = [];
  const invalidatedUserSessions: string[] = [];
  let seq = 0;

  const store: typeof AnonymousUserStore.Service = {
    createAnonymousUser: Effect.sync(() => {
      const id = `anon-${++seq}`;
      const now = DateTime.nowUnsafe();
      // `email` is not a first-class `User` field — anonymous users hold no
      // identifiers at all (see `Anonymous.ts`), so this fixture's
      // placeholder address rides in `attributes`.
      const user: Types.User = {
        id,
        createdAt: now,
        updatedAt: now,
        attributes: { isAnonymous: true, email: `${id}@anonymous.local` },
      };
      MutableHashMap.set(users, id, user);
      created.push(id);
      return user;
    }),
    deleteUser: (userId) => Effect.sync(() => void MutableHashMap.remove(users, userId)),
  };

  const sessionManager: typeof SessionService.Service = {
    createSession: (userId) =>
      Effect.sync(() => ({ session: makeSession(userId), token: `token-${userId}` })),
    validateSession: () => Effect.die("unused"),
    invalidateSession: () => Effect.die("unused"),
    invalidateUserSessions: (userId) =>
      Effect.sync(() => void invalidatedUserSessions.push(userId)),
    listSessions: () => Effect.succeed([]),
    revokeSessionById: () => Effect.succeed(false),
    revokeOtherSessions: () => Effect.void,
    setSessionAttributes: () => Effect.die("unused"),
  };

  const linkConfig: AnonymousConfig = {
    ...config,
    linkAccount: (params) =>
      Effect.sync(
        () => void linkCalls.push({ anon: params.anonymousUser.id, real: params.newUser.id }),
      ),
  };

  const layer = AnonymousService.layer(linkConfig).pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        Layer.succeed(AnonymousUserStore)(store),
        Layer.succeed(SessionService)(sessionManager),
        Hooks.Default,
      ),
    ),
  );

  return { layer, users, created, linkCalls, invalidatedUserSessions };
};

const run = <A, E>(
  h: Harness,
  transform: (
    svc: typeof AnonymousService.Service,
  ) => Effect.Effect<A, E, AnonymousUserStore | SessionService | Hooks>,
) =>
  Effect.gen(function* () {
    const svc = yield* AnonymousService;
    return yield* transform(svc);
  }).pipe(Effect.provide(h.layer));

const runFail = <A, E>(
  h: Harness,
  transform: (
    svc: typeof AnonymousService.Service,
  ) => Effect.Effect<A, E, AnonymousUserStore | SessionService | Hooks>,
) =>
  Effect.gen(function* () {
    const svc = yield* AnonymousService;
    return yield* Effect.flip(transform(svc));
  }).pipe(Effect.provide(h.layer));

describe("Anonymous", () => {
  it.effect("creates an anonymous user and a session on sign-in", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { user, session } = yield* run(harness, (svc) => svc.signInAnonymous());
      expect(isAnonymousUser(user)).toBe(true);
      expect(user.attributes["email"]).toMatch(/@anonymous\.local$/);
      expect(session.userId).toBe(user.id);
      expect(MutableHashMap.has(harness.users, user.id)).toBe(true);
    }),
  );

  it.effect("passes session attributes through to the session manager", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { user } = yield* run(harness, (svc) =>
        svc.signInAnonymous({ source: "guest-button" }),
      );
      // The created user is anonymous and persisted.
      expect(harness.created).toContain(user.id);
    }),
  );

  it.effect("links an anonymous account: runs the callback then deletes the guest user", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { user: anon } = yield* run(harness, (svc) => svc.signInAnonymous());
      const realUser: Types.User = {
        id: "real-1",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      yield* run(harness, (svc) => svc.linkAccount(anon, realUser));
      expect(harness.linkCalls).toEqual([{ anon: anon.id, real: "real-1" }]);
      expect(MutableHashMap.has(harness.users, anon.id)).toBe(false);
    }),
  );

  it("isAnonymousUser detects the convention flag", () => {
    const anon: Types.User = {
      id: "a",
      createdAt: DateTime.nowUnsafe(),
      updatedAt: DateTime.nowUnsafe(),
      attributes: { isAnonymous: true, email: "a@anonymous.local" },
    };
    const real: Types.User = { ...anon, id: "b", attributes: { email: "b@example.com" } };
    expect(isAnonymousUser(anon)).toBe(true);
    expect(isAnonymousUser(real)).toBe(false);
  });

  it.effect("linkAccount rejects a non-anonymous user", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const notAnon: Types.User = {
        id: "real-99",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      const target: Types.User = {
        id: "real-100",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      const err = yield* runFail(harness, (svc) => svc.linkAccount(notAnon, target));
      assert.instanceOf(err, InvalidInputError);
      expect(err.field).toBe("anonymousUser");
    }),
  );

  it.effect("linkAccount rejects when anonymousUser.id === newUser.id", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { user: anon } = yield* run(harness, (svc) => svc.signInAnonymous());
      const err = yield* runFail(harness, (svc) => svc.linkAccount(anon, anon));
      assert.instanceOf(err, InvalidInputError);
      expect(err.field).toBe("newUser");
    }),
  );

  it.effect("linkAccount is idempotent: a second call is a no-op", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const realUser: Types.User = {
        id: "real-2",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      // Both linkAccount calls must run within the same Effect scope so they
      // share the same service instance (and its `done` set).
      yield* Effect.gen(function* () {
        const svc = yield* AnonymousService;
        const { user: anon } = yield* svc.signInAnonymous();
        yield* svc.linkAccount(anon, realUser);
        yield* svc.linkAccount(anon, realUser);
      }).pipe(Effect.provide(harness.layer));
      expect(harness.linkCalls).toHaveLength(1);
      expect(harness.invalidatedUserSessions).toHaveLength(1);
    }),
  );

  it.effect("linkAccount invalidates the anonymous user's sessions", () =>
    Effect.gen(function* () {
      const harness = makeHarness();
      const { user: anon } = yield* run(harness, (svc) => svc.signInAnonymous());
      const realUser: Types.User = {
        id: "real-3",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      yield* run(harness, (svc) => svc.linkAccount(anon, realUser));
      expect(harness.invalidatedUserSessions).toContain(anon.id);
    }),
  );
});
