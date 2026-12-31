import { sha256Hex } from "./testing/Sha256.ts";
import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as TestClock from "effect/testing/TestClock";
import { AuthError, SessionConfigError } from "./Errors.ts";
import { composePlugins, Hooks, makePlugin, type PluginImpls, type SessionRef } from "./Hooks.ts";
import { AuditPlugin } from "./plugins/Audit.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { expectFailTagResult } from "./testing/ResultAssertions.ts";
import { make } from "./SessionService.ts";
import {
  SessionStore,
  SessionUserReader,
  type SessionAttributesUpdate,
  type SessionTouch,
} from "./SessionStore.ts";
import { memorySessionStore } from "./testing/MemoryStores.ts";
import { UserStore } from "./UserStore.ts";
import type { Session, User, SessionConfig } from "./Types.ts";
import { sessionCredentialClass } from "./Types.ts";

// Mock implementations for testing
const mockSessionStore = {
  sessions: MutableHashMap.empty<string, Session>(),

  create: (session: Session) =>
    Effect.sync(() => {
      MutableHashMap.set(mockSessionStore.sessions, session.id, session);
      return session;
    }),

  get: (sessionId: string) =>
    Effect.sync(() => MutableHashMap.get(mockSessionStore.sessions, sessionId)),

  update: (session: Session) =>
    Effect.sync(() => {
      MutableHashMap.set(mockSessionStore.sessions, session.id, session);
      return session;
    }),

  setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
    memorySessionStore(mockSessionStore.sessions).setAttributes(sessionId, update),
  touch: (sessionId: string, touch: SessionTouch) =>
    memorySessionStore(mockSessionStore.sessions).touch(sessionId, touch),

  delete: (sessionId: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(mockSessionStore.sessions, sessionId);
    }),

  deleteByUserId: (userId: string) =>
    Effect.sync(() => {
      MutableHashMap.forEach(mockSessionStore.sessions, (session, id) => {
        if (session.userId === userId) {
          MutableHashMap.remove(mockSessionStore.sessions, id);
        }
      });
    }),

  listByUserId: (userId: string) =>
    Effect.sync(() =>
      globalThis.Array.from(MutableHashMap.values(mockSessionStore.sessions)).filter(
        (session) => session.userId === userId,
      ),
    ),
};

const mockUserStore = {
  users: MutableHashMap.fromIterable<string, User>([
    [
      "user1",
      {
        id: "user1",
        name: "Test User",
        createdAt: DateTime.nowUnsafe(),
        updatedAt: DateTime.nowUnsafe(),
        attributes: {},
      },
    ],
    [
      "user2",
      {
        id: "user2",
        name: "Another User",
        createdAt: DateTime.nowUnsafe(),
        updatedAt: DateTime.nowUnsafe(),
        attributes: {},
      },
    ],
  ]),

  get: (userId: string) => Effect.sync(() => MutableHashMap.get(mockUserStore.users, userId)),
};

const SessionStoreTest = Context.make(SessionStore, mockSessionStore);
const UserStoreTest = Context.make(UserStore, mockUserStore);

const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

const sessionConfig: SessionConfig = {
  sessionExpiresIn: {
    activePeriod: 1000 * 60 * 60 * 24 * 30, // 30 days
    idlePeriod: 1000 * 60 * 60 * 24 * 14, // 14 days
  },
};

/** No refresh throttle, for cases about the refresh write itself. */
const writeEveryCall: SessionConfig = {
  sessionExpiresIn: { ...sessionConfig.sessionExpiresIn, updateAge: 0 },
};

/** The lifetime a new session starts with under `sessionExpiresIn`. */
const initialLifetime = (sessionExpiresIn: SessionConfig["sessionExpiresIn"]) =>
  Effect.provide(
    Effect.gen(function* () {
      const manager = yield* make({ sessionExpiresIn });
      const { session } = yield* manager.createSession("user1");

      return DateTime.toEpochMillis(session.expiresAt) - DateTime.toEpochMillis(session.createdAt);
    }),
    Context.merge(SessionStoreTest, UserStoreTest),
  ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

describe("SessionService", () => {
  it.effect("starts a session's expiresAt at the idle deadline, capped by activePeriod", () =>
    Effect.gen(function* () {
      expect(yield* initialLifetime(sessionConfig.sessionExpiresIn)).toBe(14 * DAY);
      expect(yield* initialLifetime({ activePeriod: HOUR, idlePeriod: DAY })).toBe(HOUR);
    }),
  );

  it.effect(
    "reads the user through a SessionUserReader instead of UserStore when one is given",
    () =>
      Effect.gen(function* () {
        const joinedUser: User = {
          id: "user1",
          name: "Joined",
          createdAt: DateTime.nowUnsafe(),
          updatedAt: DateTime.nowUnsafe(),
          attributes: {},
        };
        let userReads = 0;
        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const manager = yield* make(sessionConfig);
            const { token } = yield* manager.createSession("user1");
            const before = userReads;
            const validated = yield* manager.validateSession(token);

            return { validated, userReadsWhileValidating: userReads - before };
          }),
          Context.mergeAll(
            SessionStoreTest,
            Context.make(UserStore, {
              get: (userId: string) =>
                Effect.suspend(() => {
                  userReads += 1;
                  return mockUserStore.get(userId);
                }),
            }),
            Context.make(SessionUserReader, {
              get: (sessionId: string) =>
                mockSessionStore
                  .get(sessionId)
                  .pipe(
                    Effect.map(
                      Option.map((session) => ({ session, user: Option.some(joinedUser) })),
                    ),
                  ),
            }),
          ),
        ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

        expect(result.validated.user.name).toBe("Joined");
        expect(result.userReadsWhileValidating).toBe(0);
      }),
  );

  it.effect("should create a new session", () =>
    Effect.gen(function* () {
      const { session, token } = yield* Effect.provide(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          return yield* manager.createSession("user1", { ip: "127.0.0.1" });
        }),
        Context.merge(SessionStoreTest, UserStoreTest),
      ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

      // The record carries the stored id; the token travels beside it.
      expect(session.id).toBe(sha256Hex(token));
      // 32 random bytes, base64url without padding.
      expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(session.userId).toBe("user1");
      expect(session.expiresAt).toSatisfy(DateTime.isDateTime);
      expect(session.attributes.ip).toBe("127.0.0.1");
    }),
  );

  it.effect("should validate a valid session", () =>
    Effect.gen(function* () {
      // Clear mock store
      MutableHashMap.clear(mockSessionStore.sessions);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const session = yield* manager.createSession("user1");
          return yield* manager.validateSession(session.token);
        }),
        Context.merge(SessionStoreTest, UserStoreTest),
      ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

      expect(result.session.userId).toBe("user1");
      expect(result.user.id).toBe("user1");
      expect(result.user.name).toBe("Test User");
    }),
  );

  it.effect("should fail to validate expired session", () =>
    Effect.gen(function* () {
      MutableHashMap.clear(mockSessionStore.sessions);

      const result = yield* Effect.result(
        Effect.provide(
          Effect.gen(function* () {
            const manager = yield* make({
              sessionExpiresIn: { activePeriod: 1000, idlePeriod: 1000 },
            });
            const session = yield* manager.createSession("user1");
            // Backdate the stored session past both periods.
            const past = DateTime.makeUnsafe((yield* DateTime.now).epochMilliseconds - 10_000);
            MutableHashMap.set(mockSessionStore.sessions, session.session.id, {
              ...session.session,
              createdAt: past,
              lastActivityAt: past,
              expiresAt: past,
            });
            return yield* manager.validateSession(session.token);
          }),
          Context.merge(SessionStoreTest, UserStoreTest),
        ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer))),
      );

      expect(result._tag).toBe("Failure");

      assert(Result.isFailure(result));

      expect(result.failure._tag).toBe("SessionExpiredError");
    }),
  );

  it.effect("should invalidate a session", () =>
    Effect.gen(function* () {
      MutableHashMap.clear(mockSessionStore.sessions);

      const result = yield* Effect.result(
        Effect.provide(
          Effect.gen(function* () {
            const manager = yield* make(sessionConfig);
            const session = yield* manager.createSession("user1");
            yield* manager.invalidateSession(session.token);
            return yield* manager.validateSession(session.token);
          }),
          Context.merge(SessionStoreTest, UserStoreTest),
        ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer))),
      );

      expect(result._tag).toBe("Failure");

      assert(Result.isFailure(result));

      expect(result.failure._tag).toBe("SessionNotFoundError");
    }),
  );

  it.effect(
    "create→validate round-trip: store keyed by hash, only the token is the credential",
    () =>
      Effect.gen(function* () {
        MutableHashMap.clear(mockSessionStore.sessions);

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const manager = yield* make(sessionConfig);
            const { session, token } = yield* manager.createSession("user1");
            const storedKeys = globalThis.Array.from(
              MutableHashMap.keys(mockSessionStore.sessions),
            );
            const validated = yield* manager.validateSession(token);
            // The stored id is not a credential: presenting it finds nothing.
            const byStoredId = yield* Effect.result(manager.validateSession(session.id));

            return { token, session, storedKeys, validated, byStoredId };
          }),
          Context.merge(SessionStoreTest, UserStoreTest),
        ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

        // The raw token is not a key in the store, only its hash is.
        expect(result.storedKeys).not.toContain(result.token);
        expect(result.storedKeys).toEqual([sha256Hex(result.token)]);
        // Validation answers the session under its stored id, never the token.
        expect(result.validated.session.id).toBe(sha256Hex(result.token));
        expect(result.validated.session.id).toBe(result.session.id);
        expect(result.validated.user.id).toBe("user1");
        expectFailTagResult(result.byStoredId, "SessionNotFoundError");
      }),
  );

  it.effect("revokeOtherSessions keeps the session with the given stored id", () =>
    Effect.gen(function* () {
      MutableHashMap.clear(mockSessionStore.sessions);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const kept = yield* manager.createSession("user1");
          const other = yield* manager.createSession("user1");
          yield* manager.revokeOtherSessions("user1", kept.session.id);

          return {
            kept: yield* Effect.result(manager.validateSession(kept.token)),
            other: yield* Effect.result(manager.validateSession(other.token)),
          };
        }),
        Context.merge(SessionStoreTest, UserStoreTest),
      ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

      expect(Result.isSuccess(result.kept)).toBe(true);
      expectFailTagResult(result.other, "SessionNotFoundError");
    }),
  );

  it.effect("setSessionAttributes addresses the session by its stored id", () =>
    Effect.gen(function* () {
      MutableHashMap.clear(mockSessionStore.sessions);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const { session, token } = yield* manager.createSession("user1");
          const updated = yield* manager.setSessionAttributes(session.id, { theme: "dark" });
          const byToken = yield* Effect.result(
            manager.setSessionAttributes(token, { theme: "light" }),
          );

          return { session, updated, byToken };
        }),
        Context.merge(SessionStoreTest, UserStoreTest),
      ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

      expect(result.updated.id).toBe(result.session.id);
      expect(result.updated.attributes["theme"]).toBe("dark");
      // The raw token names no stored session.
      assert(Result.isFailure(result.byToken));
      expect(result.byToken.failure._tag).toBe("SessionNotFoundError");
    }),
  );

  it.effect("setSessionAttributes writes only what it names, whatever landed meanwhile", () =>
    Effect.gen(function* () {
      const sessions = MutableHashMap.empty<string, Session>();
      const memory = memorySessionStore(sessions);
      const store = {
        ...memory,
        // Another request has written by the time this one's read answers.
        get: (sessionId: string) => Effect.tap(memory.get(sessionId), () => Effect.yieldNow),
        update: (session: Session) => Effect.die(`unexpected whole-record write of ${session.id}`),
      };
      const stored = yield* Effect.gen(function* () {
        const manager = yield* make(sessionConfig);
        const { session } = yield* manager.createSession("user1");
        yield* Effect.all(
          [
            manager.setSessionAttributes(session.id, { theme: "dark" }),
            manager.setSessionAttributes(session.id, { locale: "en-AU" }),
          ],
          { concurrency: "unbounded" },
        );
        return yield* memory.get(session.id);
      }).pipe(
        Effect.provide(Context.merge(Context.make(SessionStore, store), UserStoreTest)),
        Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)),
      );
      expect(Option.getOrUndefined(stored)?.attributes).toMatchObject({
        theme: "dark",
        locale: "en-AU",
      });
    }),
  );

  it.effect("setSessionAttributes never changes how the session was issued", () =>
    Effect.gen(function* () {
      MutableHashMap.clear(mockSessionStore.sessions);

      const updated = yield* Effect.provide(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const machine = yield* manager.createSession("user1", {
            credentialClass: "machine",
            deviceGrant: { clientId: "cli", scopes: ["read"] },
          });
          const interactive = yield* manager.createSession("user1");

          return {
            machine: yield* manager.setSessionAttributes(machine.session.id, {
              credentialClass: "interactive",
              deviceGrant: { clientId: "other", scopes: ["admin"] },
              theme: "dark",
            }),
            interactive: yield* manager.setSessionAttributes(interactive.session.id, {
              credentialClass: "machine",
            }),
          };
        }),
        Context.merge(SessionStoreTest, UserStoreTest),
      ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

      expect(updated.machine.attributes).toEqual({
        credentialClass: "machine",
        deviceGrant: { clientId: "cli", scopes: ["read"] },
        theme: "dark",
      });
      expect(sessionCredentialClass(updated.machine)).toBe("machine");
      expect(updated.interactive.attributes).toEqual({});
    }),
  );

  it.effect("afterSignOut observes the stored id, never the token", () =>
    Effect.gen(function* () {
      MutableHashMap.clear(mockSessionStore.sessions);
      const seen: Array<string> = [];
      const hooks = makePlugin({
        afterSignOut: Hooks.tap((ref: SessionRef) =>
          Effect.sync(() => void seen.push(ref.sessionId)),
        ),
      }).pipe(Layer.provide(Hooks.Default));

      const { session, token } = yield* Effect.provide(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const issued = yield* manager.createSession("user1");
          yield* manager.invalidateSession(issued.token);

          return issued;
        }),
        Context.merge(SessionStoreTest, UserStoreTest),
      ).pipe(Effect.provide(Layer.merge(hooks, PlatformCrypto.layer)));

      expect(seen).toEqual([session.id]);
      expect(seen).not.toContain(token);
    }),
  );

  describe("updateAge write-throttle", () => {
    beforeEach(() => {
      MutableHashMap.clear(mockSessionStore.sessions);
    });

    it.effect("writes on every call with updateAge 0", () =>
      Effect.gen(function* () {
        let updateCallCount = 0;
        const trackingStore = {
          ...mockSessionStore,
          touch: (sessionId: string, touch: SessionTouch) => {
            updateCallCount++;
            return mockSessionStore.touch(sessionId, touch);
          },
        };

        yield* Effect.provide(
          Effect.gen(function* () {
            const manager = yield* make(writeEveryCall);
            const session = yield* manager.createSession("user1");
            yield* manager.validateSession(session.token);
            yield* manager.validateSession(session.token);
          }),
          Context.merge(
            Context.make(SessionStore, trackingStore),
            Context.make(UserStore, mockUserStore),
          ),
        ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

        expect(updateCallCount).toBe(2);
      }),
    );

    it.each([
      ["14 days, so a day", 14 * DAY, 23 * HOUR, 0],
      ["14 days, so a day", 14 * DAY, 25 * HOUR, 1],
      ["1 hour, so 30 minutes", HOUR, 29 * MINUTE, 0],
      ["1 hour, so 30 minutes", HOUR, 31 * MINUTE, 1],
    ])(
      "throttles by default: idlePeriod %s; last write %d ms ago",
      async (_label, idlePeriod, age, writes) => {
        const sessions = MutableHashMap.empty<string, Session>();
        const store = memorySessionStore(sessions);
        let touches = 0;
        const countingStore: typeof SessionStore.Service = {
          ...store,
          touch: (sessionId, touch) => {
            touches++;
            return store.touch(sessionId, touch);
          },
        };

        await Effect.runPromise(
          Effect.gen(function* () {
            const manager = yield* make({
              sessionExpiresIn: { activePeriod: 30 * DAY, idlePeriod },
            });
            const created = yield* manager.createSession("user1");
            const aged = DateTime.makeUnsafe(
              DateTime.toEpochMillis(created.session.lastActivityAt) - age,
            );
            MutableHashMap.set(sessions, created.session.id, {
              ...created.session,
              createdAt: aged,
              lastActivityAt: aged,
            });
            yield* manager.validateSession(created.token);
          }).pipe(
            Effect.provide(
              Context.merge(
                Context.make(SessionStore, countingStore),
                Context.make(UserStore, mockUserStore),
              ),
            ),
            Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)),
          ),
        );

        expect(touches).toBe(writes);
      },
    );

    it.effect("skips the store write when the session was refreshed within updateAge", () =>
      Effect.gen(function* () {
        let updateCallCount = 0;
        const trackingStore = {
          ...mockSessionStore,
          touch: (sessionId: string, touch: SessionTouch) => {
            updateCallCount++;
            return mockSessionStore.touch(sessionId, touch);
          },
        };

        const configWithUpdateAge: SessionConfig = {
          sessionExpiresIn: {
            activePeriod: 1000 * 60 * 60 * 24 * 30,
            idlePeriod: 1000 * 60 * 60 * 24 * 14,
            updateAge: 1000 * 60 * 60 * 24, // 1 day threshold
          },
        };

        yield* Effect.provide(
          Effect.gen(function* () {
            const manager = yield* make(configWithUpdateAge);
            const session = yield* manager.createSession("user1");
            // First validate: session was just created (lastActivityAt = now), so
            // timeSinceUpdate ≈ 0 which is < updateAge → write is skipped.
            yield* manager.validateSession(session.token);
            // Second validate immediately: still within updateAge → write skipped.
            yield* manager.validateSession(session.token);
          }),
          Context.merge(
            Context.make(SessionStore, trackingStore),
            Context.make(UserStore, mockUserStore),
          ),
        ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

        expect(updateCallCount).toBe(0);
      }),
    );

    it.effect("writes to the store once the updateAge window has elapsed", () =>
      Effect.gen(function* () {
        let updateCallCount = 0;
        const sessions = MutableHashMap.empty<string, Session>();
        const timedStore = {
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
          touch: (sessionId: string, touch: SessionTouch) => {
            updateCallCount++;
            return memorySessionStore(sessions).touch(sessionId, touch);
          },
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
                (state) => state.userId === userId,
              ),
            ),
        };

        const configWithShortUpdateAge: SessionConfig = {
          sessionExpiresIn: {
            activePeriod: 1000 * 60 * 60 * 24 * 30,
            idlePeriod: 1000 * 60 * 60 * 24 * 14,
            updateAge: 100, // 100ms threshold — easy to exceed in a test
          },
        };

        const rawToken = yield* Effect.provide(
          Effect.gen(function* () {
            const manager = yield* make(configWithShortUpdateAge);
            const session = yield* manager.createSession("user1");
            // First validate: created just now, timeSinceUpdate ≈ 0 < 100ms → skip.
            yield* manager.validateSession(session.token);

            return session.token;
          }),
          Context.merge(
            Context.make(SessionStore, timedStore),
            Context.make(UserStore, mockUserStore),
          ),
        ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

        expect(updateCallCount).toBe(0);

        // Manually age the session's lastActivityAt beyond the updateAge threshold.
        const tokenHash = sha256Hex(rawToken);
        const stored = Option.getOrUndefined(MutableHashMap.get(sessions, tokenHash));
        assert(stored !== undefined, "the session is stored");

        MutableHashMap.set(sessions, tokenHash, {
          ...stored,
          lastActivityAt: DateTime.makeUnsafe(DateTime.toEpochMillis(stored.lastActivityAt) - 200),
        });

        yield* Effect.provide(
          Effect.gen(function* () {
            const manager = yield* make(configWithShortUpdateAge);
            yield* manager.validateSession(rawToken);
          }),
          Context.merge(
            Context.make(SessionStore, timedStore),
            Context.make(UserStore, mockUserStore),
          ),
        ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

        expect(updateCallCount).toBe(1);
      }),
    );

    it.effect("keeps an attribute write that lands between the refresh's read and its write", () =>
      Effect.gen(function* () {
        const sessions = MutableHashMap.empty<string, Session>();
        const store = memorySessionStore(sessions);
        // Another request changes the session's attributes right after the read.
        const racingStore: typeof SessionStore.Service = {
          ...store,
          get: (sessionId) =>
            store.get(sessionId).pipe(
              Effect.tap((session) =>
                Option.isNone(session)
                  ? Effect.void
                  : store.update({
                      ...session.value,
                      attributes: { activeOrganizationId: "org-1" },
                    }),
              ),
            ),
        };

        const { validated, stored } = yield* Effect.provide(
          Effect.gen(function* () {
            const manager = yield* make(writeEveryCall);
            const issued = yield* manager.createSession("user1", { a: 1 });

            return {
              validated: yield* manager.validateSession(issued.token),
              stored: yield* store.get(issued.session.id),
            };
          }),
          Context.merge(
            Context.make(SessionStore, racingStore),
            Context.make(UserStore, mockUserStore),
          ),
        ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

        expect(Option.getOrUndefined(stored)?.attributes).toEqual({
          activeOrganizationId: "org-1",
        });
        expect(validated.session.attributes).toEqual({ activeOrganizationId: "org-1" });
      }),
    );

    it.effect(
      "refuses, and does not recreate, a session revoked between the read and the refresh",
      () =>
        Effect.gen(function* () {
          const sessions = MutableHashMap.empty<string, Session>();
          const store = memorySessionStore(sessions);
          // A sign-out elsewhere deletes the session right after the read.
          const racingStore: typeof SessionStore.Service = {
            ...store,
            get: (sessionId) =>
              store.get(sessionId).pipe(Effect.tap(() => store.delete(sessionId))),
          };

          const { result, stored } = yield* Effect.provide(
            Effect.gen(function* () {
              const manager = yield* make(writeEveryCall);
              const issued = yield* manager.createSession("user1");

              return {
                result: yield* Effect.result(manager.validateSession(issued.token)),
                stored: yield* store.get(issued.session.id),
              };
            }),
            Context.merge(
              Context.make(SessionStore, racingStore),
              Context.make(UserStore, mockUserStore),
            ),
          ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

          assert(Result.isFailure(result));
          expect(result.failure._tag).toBe("SessionNotFoundError");
          expect(Option.isNone(stored)).toBe(true);
        }),
    );

    it.effect("still enforces expiry even when write is throttled", () =>
      Effect.gen(function* () {
        const sessions = MutableHashMap.empty<string, Session>();
        const timedStore = {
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
                (state) => state.userId === userId,
              ),
            ),
        };

        // updateAge is very long (1 year), so writes are always throttled.
        // But the stored session is backdated, so it has already expired.

        const result = yield* Effect.result(
          Effect.provide(
            Effect.gen(function* () {
              const manager = yield* make({
                sessionExpiresIn: {
                  activePeriod: 1000,
                  idlePeriod: 2 * 365 * DAY,
                  updateAge: 365 * DAY, // 1 year — throttle always active
                },
              });
              const session = yield* manager.createSession("user1");
              // Backdate the stored session so it is already expired.
              const past = DateTime.makeUnsafe((yield* DateTime.now).epochMilliseconds - 10_000);
              MutableHashMap.set(sessions, session.session.id, {
                ...session.session,
                createdAt: past,
                lastActivityAt: past,
                expiresAt: past,
              });
              return yield* manager.validateSession(session.token);
            }),
            Context.merge(
              Context.make(SessionStore, timedStore),
              Context.make(UserStore, mockUserStore),
            ),
          ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer))),
        );

        expect(result._tag).toBe("Failure");

        assert(Result.isFailure(result));

        expect(result.failure._tag).toBe("SessionExpiredError");
      }),
    );
  });

  it.effect("should invalidate all user sessions", () =>
    Effect.gen(function* () {
      MutableHashMap.clear(mockSessionStore.sessions);

      const results = yield* Effect.provide(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const session1 = yield* manager.createSession("user1");
          const session2 = yield* manager.createSession("user1");
          const session3 = yield* manager.createSession("user2");

          yield* manager.invalidateUserSessions("user1");

          const result1 = yield* Effect.result(manager.validateSession(session1.token));
          const result2 = yield* Effect.result(manager.validateSession(session2.token));
          const result3 = yield* manager.validateSession(session3.token);

          return { result1, result2, result3 };
        }),
        Context.merge(SessionStoreTest, UserStoreTest),
      ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

      // User1 sessions should be invalidated
      expect(results.result1._tag).toBe("Failure");
      expect(results.result2._tag).toBe("Failure");
      // User2 session should still be valid
      expect(results.result3.user.id).toBe("user2");
    }),
  );

  it.effect("never lets an impersonation session outlive its impersonationExpiresAt", () =>
    Effect.gen(function* () {
      MutableHashMap.clear(mockSessionStore.sessions);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const deadline = (yield* Clock.currentTimeMillis) + 60_000;
          const issued = yield* manager.createSession("user1", {
            impersonatedBy: "admin-1",
            impersonationExpiresAt: deadline,
          });
          yield* TestClock.adjust("30 seconds");
          // A sliding refresh stays capped at the deadline.
          const refreshed = yield* manager.validateSession(issued.token);
          yield* TestClock.adjust("31 seconds");
          const late = yield* Effect.result(manager.validateSession(issued.token));

          return { deadline, issued, refreshed, late };
        }),
        Context.merge(SessionStoreTest, UserStoreTest),
      ).pipe(
        Effect.provide(Layer.mergeAll(Hooks.Default, PlatformCrypto.layer, TestClock.layer())),
      );

      expect(DateTime.toEpochMillis(result.issued.session.expiresAt)).toBe(result.deadline);
      expect(DateTime.toEpochMillis(result.refreshed.session.expiresAt)).toBe(result.deadline);
      assert(Result.isFailure(result.late));
      expect(result.late.failure._tag).toBe("SessionExpiredError");
      expect(MutableHashMap.has(mockSessionStore.sessions, result.issued.session.id)).toBe(false);
    }),
  );
});
const runWithHooks = <A, E>(
  program: Effect.Effect<A, E, SessionStore | UserStore | Hooks | PlatformCrypto.Services>,
  hooks: Layer.Layer<Hooks>,
) =>
  Effect.provide(program, Context.merge(SessionStoreTest, UserStoreTest)).pipe(
    Effect.provide(Layer.merge(hooks, PlatformCrypto.layer)),
  );

const denyHook = () => Effect.fail(new AuthError({ message: "denied by plugin" }));

const encodeJson = Schema.encodeSync(Schema.fromJsonString(Schema.Unknown));

// The session input hooks see the stored id (the token's digest), never
// the raw token, and are observe-or-deny: what they return is not read back.
describe("session input hooks", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockSessionStore.sessions);
  });

  it.effect("beforeValidateSession sees hashToken(token), never the token", () =>
    Effect.gen(function* () {
      const seen: Array<string> = [];
      const hooks = makePlugin({
        beforeValidateSession: (ref: SessionRef) =>
          Effect.sync(() => (seen.push(ref.sessionId), ref)),
      }).pipe(Layer.provide(Hooks.Default));

      const { token, validated } = yield* runWithHooks(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const issued = yield* manager.createSession("user1");
          const answered = yield* manager.validateSession(issued.token);

          return { token: issued.token, validated: answered };
        }),
        hooks,
      );

      expect(seen).toEqual([sha256Hex(token)]);
      expect(seen).not.toContain(token);
      expect(validated.session.id).toBe(sha256Hex(token));
    }),
  );

  it.effect("beforeSignOut sees hashToken(token), never the token", () =>
    Effect.gen(function* () {
      const seen: Array<string> = [];
      const hooks = makePlugin({
        beforeSignOut: (ref: SessionRef) => Effect.sync(() => (seen.push(ref.sessionId), ref)),
      }).pipe(Layer.provide(Hooks.Default));

      const token = yield* runWithHooks(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const issued = yield* manager.createSession("user1");
          yield* manager.invalidateSession(issued.token);

          return issued.token;
        }),
        hooks,
      );

      expect(seen).toEqual([sha256Hex(token)]);
      expect(seen).not.toContain(token);
      expect(MutableHashMap.has(mockSessionStore.sessions, sha256Hex(token))).toBe(false);
    }),
  );

  it.effect("a denying beforeValidateSession refuses validation", () =>
    Effect.gen(function* () {
      const hooks = makePlugin({ beforeValidateSession: denyHook }).pipe(
        Layer.provide(Hooks.Default),
      );

      const result = yield* runWithHooks(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const issued = yield* manager.createSession("user1");
          return yield* Effect.result(manager.validateSession(issued.token));
        }),
        hooks,
      );

      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("AuthError");
      expect(result.failure.message).toBe("denied by plugin");
    }),
  );

  it.effect("a denying beforeSignOut refuses sign-out and keeps the session", () =>
    Effect.gen(function* () {
      const hooks = makePlugin({ beforeSignOut: denyHook }).pipe(Layer.provide(Hooks.Default));

      const { token, result } = yield* runWithHooks(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const issued = yield* manager.createSession("user1");
          const outcome = yield* Effect.result(manager.invalidateSession(issued.token));

          return { token: issued.token, result: outcome };
        }),
        hooks,
      );

      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("AuthError");
      expect(MutableHashMap.has(mockSessionStore.sessions, sha256Hex(token))).toBe(true);
    }),
  );

  it.effect("a hook cannot redirect validation or sign-out to another session", () =>
    Effect.gen(function* () {
      let target = "";
      const redirect = () => Effect.succeed({ sessionId: target });
      const hooks = makePlugin({
        beforeValidateSession: redirect,
        beforeSignOut: redirect,
      }).pipe(Layer.provide(Hooks.Default));

      const { first, second, validated } = yield* runWithHooks(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const mine = yield* manager.createSession("user1");
          const theirs = yield* manager.createSession("user2");
          // Point the hooks at the other session, by token and by stored id.
          target = theirs.token;
          const answered = yield* manager.validateSession(mine.token);
          target = theirs.session.id;
          yield* manager.invalidateSession(mine.token);

          return { first: mine, second: theirs, validated: answered };
        }),
        hooks,
      );

      // The presented token decides: the hook's return value is not read back.
      expect(validated.user.id).toBe("user1");
      expect(validated.session.id).toBe(first.session.id);
      expect(MutableHashMap.has(mockSessionStore.sessions, first.session.id)).toBe(false);
      expect(MutableHashMap.has(mockSessionStore.sessions, second.session.id)).toBe(true);
    }),
  );

  it.effect("no plugin observes the session token through any hook", () =>
    Effect.gen(function* () {
      const observed: Array<string> = [];
      const record = <V>(value: V) => Effect.sync(() => (observed.push(encodeJson(value)), value));
      // A spy on every hook point, stacked over the built-in AuditPlugin.
      const Spy = makePlugin(
        Effect.gen(function* () {
          const inner = yield* Hooks;

          const impls: PluginImpls = Record.fromEntries(
            Array.map(Record.keys(inner), (key) => [key, record]),
          );
          return impls;
        }),
      );
      const hooks = composePlugins([AuditPlugin, Spy]).pipe(Layer.provide(Hooks.Default));

      const token = yield* runWithHooks(
        Effect.gen(function* () {
          const manager = yield* make(sessionConfig);
          const issued = yield* manager.createSession("user1");
          yield* manager.validateSession(issued.token);
          yield* manager.invalidateSession(issued.token);

          return issued.token;
        }),
        hooks,
      );

      // before/afterCreateSession, before/afterValidateSession, beforeSignOut,
      // afterSessionsEnded, afterSignOut.
      expect(observed.length).toBe(7);
      expect(observed.filter((value) => value.includes(token))).toEqual([]);
      expect(observed.some((value) => value.includes(sha256Hex(token)))).toBe(true);
    }),
  );
});

/** Build the service with `sessionExpiresIn`, its exit kept. */
const build = (sessionExpiresIn: SessionConfig["sessionExpiresIn"]) =>
  Effect.exit(
    Effect.provide(make({ sessionExpiresIn }), Context.merge(SessionStoreTest, UserStoreTest)).pipe(
      Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)),
    ),
  );

// A `sessionExpiresIn` that cannot work fails the layer build, and a
// best-effort session write that fails is logged, never dropped.
describe("session config and best-effort writes", () => {
  it.each([
    ["a NaN activePeriod", { activePeriod: Number.NaN, idlePeriod: 1000 }, "activePeriod"],
    ["a zero activePeriod", { activePeriod: 0, idlePeriod: 1000 }, "activePeriod"],
    ["a negative idlePeriod", { activePeriod: 1000, idlePeriod: -1 }, "idlePeriod"],
    ["an infinite idlePeriod", { activePeriod: 1000, idlePeriod: Infinity }, "idlePeriod"],
    ["a negative updateAge", { activePeriod: 1000, idlePeriod: 1000, updateAge: -1 }, "updateAge"],
    [
      "a NaN updateAge",
      { activePeriod: 1000, idlePeriod: 1000, updateAge: Number.NaN },
      "updateAge",
    ],
    [
      "an updateAge as long as idlePeriod",
      { activePeriod: 10_000, idlePeriod: 1000, updateAge: 1000 },
      "updateAge",
    ],
  ] as const)("dies at build with SessionConfigError for %s", async (_, config, field) => {
    const exit = await Effect.runPromise(build(config));
    assert(Exit.isFailure(exit));
    const defect = Cause.squash(exit.cause);
    assert(defect instanceof SessionConfigError);
    expect(defect.message).toContain(field);
  });

  it.effect("accepts sound periods, and an updateAge of 0", () =>
    Effect.gen(function* () {
      const exit = yield* build({ activePeriod: 1000, idlePeriod: 2000, updateAge: 0 });
      expect(Exit.isSuccess(exit)).toBe(true);
    }),
  );

  it.effect("logs a failed refresh write and still validates the session", () =>
    Effect.gen(function* () {
      MutableHashMap.clear(mockSessionStore.sessions);
      const logs: Array<{ readonly level: string; readonly line: string }> = [];
      const collector = Logger.make((options) => {
        logs.push({ level: options.logLevel, line: Logger.formatJson.log(options) });
      });
      const failingUpdate = Context.make(SessionStore, {
        ...mockSessionStore,
        touch: () => Effect.fail(new AuthError({ message: "store write failed" })),
      });

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const manager = yield* make(writeEveryCall);
          const { token } = yield* manager.createSession("user1");
          return yield* manager.validateSession(token);
        }),
        Context.merge(failingUpdate, UserStoreTest),
      ).pipe(
        Effect.provide(
          Layer.mergeAll(Hooks.Default, PlatformCrypto.layer, Logger.layer([collector])),
        ),
      );

      expect(result.user.id).toBe("user1");
      expect(
        logs.some(
          (log) =>
            log.level === "Warn" &&
            log.line.includes("refreshing a session failed") &&
            log.line.includes("store write failed"),
        ),
      ).toBe(true);
    }),
  );
});

const standing = (id: string, attributes: User["attributes"]): User => ({
  id,
  createdAt: DateTime.nowUnsafe(),
  updatedAt: DateTime.nowUnsafe(),
  attributes,
});

const run = <A, E>(
  program: (manager: Effect.Success<ReturnType<typeof make>>) => Effect.Effect<A, E>,
) =>
  Effect.provide(
    Effect.flatMap(make(sessionConfig), program),
    Context.merge(SessionStoreTest, UserStoreTest),
  ).pipe(Effect.provide(Layer.merge(Hooks.Default, PlatformCrypto.layer)));

const setUser = (user: User) => MutableHashMap.set(mockUserStore.users, user.id, user);

describe("user standing, enforced with no plugin", () => {
  beforeEach(() => {
    MutableHashMap.clear(mockSessionStore.sessions);
  });

  it.each([
    ["banned", { banned: true }, "Your account has been suspended"],
    ["SCIM-deactivated", { scimDeactivated: true }, "Your account has been deactivated"],
  ])("refuses to create a session for a %s user", async (_, attributes, message) => {
    setUser(standing("standing-user", attributes));
    const result = await Effect.runPromise(
      run((manager) => Effect.result(manager.createSession("standing-user"))),
    );
    assert(Result.isFailure(result));
    expect(result.failure._tag).toBe("UserBannedError");
    expect(result.failure.message).toBe(message);
    expect(MutableHashMap.size(mockSessionStore.sessions)).toBe(0);
  });

  it.each([
    ["banned", { banned: true }],
    ["SCIM-deactivated", { scimDeactivated: true }],
  ])(
    "refuses a session a %s user still presents, and serves it once reinstated",
    async (_, attributes) => {
      setUser(standing("standing-user", {}));
      const result = await Effect.runPromise(
        run((manager) =>
          Effect.gen(function* () {
            const { token } = yield* manager.createSession("standing-user");
            setUser(standing("standing-user", attributes));
            const refused = yield* Effect.result(manager.validateSession(token));
            setUser(standing("standing-user", {}));
            const served = yield* manager.validateSession(token);

            return { refused, served };
          }),
        ),
      );
      assert(Result.isFailure(result.refused));
      expect(result.refused.failure._tag).toBe("UserBannedError");
      expect(result.served.user.id).toBe("standing-user");
    },
  );

  it.effect("serves a user whose ban has lapsed", () =>
    Effect.gen(function* () {
      setUser(standing("standing-user", { banned: true, banExpires: 0 }));
      const result = yield* run((manager) =>
        Effect.flatMap(manager.createSession("standing-user"), ({ token }) =>
          manager.validateSession(token),
        ),
      );
      expect(result.user.id).toBe("standing-user");
    }),
  );
});
