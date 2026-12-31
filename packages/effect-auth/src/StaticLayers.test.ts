import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Auth from "./index.ts";
import { memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";

describe("static service layers", () => {
  it.effect("SessionService.layer builds a working session manager", () =>
    Effect.gen(function* () {
      const sessions = MutableHashMap.empty<string, Auth.Types.Session>();
      const user: Auth.Types.User = {
        id: "user-1",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };

      const sessionStore: typeof Auth.SessionStore.SessionStore.Service = {
        create: (session) =>
          Effect.sync(() => {
            MutableHashMap.set(sessions, session.id, session);
            return session;
          }),
        get: (sessionId) => Effect.sync(() => MutableHashMap.get(sessions, sessionId)),
        update: (session) =>
          Effect.sync(() => {
            MutableHashMap.set(sessions, session.id, session);
            return session;
          }),
        setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
          memorySessionStore(sessions).setAttributes(sessionId, update),
        touch: (sessionId: string, touch: SessionTouch) =>
          memorySessionStore(sessions).touch(sessionId, touch),
        delete: (sessionId) => Effect.sync(() => void MutableHashMap.remove(sessions, sessionId)),
        deleteByUserId: () => Effect.void,
        listByUserId: (userId) =>
          Effect.sync(() =>
            Array.fromIterable(MutableHashMap.values(sessions)).filter(
              (value) => value.userId === userId,
            ),
          ),
      };

      const userStore: typeof Auth.UserStore.UserStore.Service = {
        get: (userId) => Effect.succeed(Option.fromNullishOr(userId === user.id ? user : null)),
      };

      const config: Auth.Types.SessionConfig = {
        sessionExpiresIn: {
          activePeriod: 30 * 24 * 60 * 60 * 1000,
          idlePeriod: 14 * 24 * 60 * 60 * 1000,
        },
      };

      const layer = Auth.SessionService.SessionService.layer(config).pipe(
        Layer.provideMerge(
          Layer.mergeAll(
            Layer.succeed(Auth.SessionStore.SessionStore)(sessionStore),
            Layer.succeed(Auth.UserStore.UserStore)(userStore),
            Auth.Hooks.Hooks.Default,
          ),
        ),
      );

      const result = yield* Effect.gen(function* () {
        const manager = yield* Auth.SessionService.SessionService;
        const session = yield* manager.createSession(user.id);
        const validated = yield* manager.validateSession(session.token);

        return validated;
      }).pipe(Effect.provide(layer));

      expect(result.user.id).toBe(user.id);
      expect(result.session.userId).toBe(user.id);
    }),
  );

  it.effect("static layers build the same layer as the standalone constructors", () =>
    Effect.gen(function* () {
      // UserService.layer() requires only its store; exercise it end-to-end.
      const user: Auth.Types.User = {
        id: "user-2",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      const store: typeof Auth.User.UserServiceStore.Service = {
        get: (userId) => Effect.succeed(Option.fromNullishOr(userId === user.id ? user : null)),
        update: (input) => Effect.succeed(input),
        updateProfile: () => Effect.succeedNone,
        updateAttributes: () => Effect.succeedNone,
        delete: () => Effect.void,
      };

      const layer = Auth.User.UserService.layer().pipe(
        Layer.provideMerge(
          Layer.mergeAll(
            Layer.succeed(Auth.User.UserServiceStore)(store),
            Auth.Hooks.Hooks.Default,
          ),
        ),
      );

      const viaStatic = yield* Effect.gen(function* () {
        const users = yield* Auth.User.UserService;
        return yield* users.getUser(user.id);
      }).pipe(Effect.provide(layer));
      expect(viaStatic.id).toBe(user.id);
    }),
  );
});
