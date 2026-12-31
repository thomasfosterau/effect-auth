import { sha256Hex } from "./Sha256.ts";
import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import { ApiKeyService } from "../ApiKey.ts";
import { SessionService } from "../SessionService.ts";
import * as Testing from "./index.ts";

const ada = Testing.fixtureUser({ name: "Ada" });
/** The owner of the keys the `apiKeyServiceLayer` cases mint. */
const keyOwner = { ...Testing.fixtureUser({ name: "Key owner" }), id: "user-1" };

describe("sessionServiceLayer", () => {
  it.effect("round-trips create, validate and revoke", () =>
    Effect.gen(function* () {
      const program = Effect.fn("sessionRoundTrip")(function* () {
        const sessions = yield* SessionService;
        const created = yield* sessions.createSession(ada.id);
        expect((yield* sessions.validateSession(created.token)).user.id).toBe(ada.id);
        yield* sessions.invalidateSession(created.token);
        const failure = yield* Effect.flip(sessions.validateSession(created.token));
        expect(failure._tag).toBe("SessionNotFoundError");
      });
      yield* program().pipe(Effect.provide(Testing.sessionServiceLayer({ users: [ada] })));
    }),
  );

  it.effect("rejects a user that was not seeded and accepts a custom config", () =>
    Effect.gen(function* () {
      const program = Effect.fn("unseededUser")(function* () {
        const sessions = yield* SessionService;
        const created = yield* sessions.createSession("stranger");
        const failure = yield* Effect.flip(sessions.validateSession(created.token));
        expect(failure._tag).toBe("UserNotFoundError");
      });
      yield* program().pipe(
        Effect.provide(
          Testing.sessionServiceLayer({
            users: [ada],
            config: { sessionExpiresIn: { activePeriod: 1000, idlePeriod: 500 } },
          }),
        ),
      );
    }),
  );

  it.effect("starts each build empty", () =>
    Effect.gen(function* () {
      const layer = Testing.sessionServiceLayer({ users: [ada] });
      const create = Effect.flatMap(SessionService, (state) => state.createSession(ada.id));
      const list = Effect.flatMap(SessionService, (state) => state.listSessions(ada.id));
      const afterCreate = yield* create.pipe(Effect.andThen(list), Effect.provide(layer));
      expect(afterCreate).toHaveLength(1);
      expect(yield* list.pipe(Effect.provide(layer))).toHaveLength(0);
    }),
  );
});

describe("apiKeyServiceLayer", () => {
  it.effect("round-trips create, verify and revoke", () =>
    Effect.gen(function* () {
      const program = Effect.fn("apiKeyRoundTrip")(function* () {
        const apiKeys = yield* ApiKeyService;
        const created = yield* apiKeys.create("user-1", { name: "CI" });
        const ok = yield* apiKeys.verify(created.key);
        expect(ok.valid).toBe(true);
        expect(ok.apiKey?.userId).toBe("user-1");
        yield* apiKeys.delete("user-1", created.apiKey.id);
        expect((yield* apiKeys.verify(created.key)).valid).toBe(false);
      });
      yield* program().pipe(Effect.provide(Testing.apiKeyServiceLayer({ users: [keyOwner] })));
    }),
  );

  it.effect("a disabled key fails verify", () =>
    Effect.gen(function* () {
      const program = Effect.fn("disabledKey")(function* () {
        const apiKeys = yield* ApiKeyService;
        const created = yield* apiKeys.create("user-1");
        yield* apiKeys.update("user-1", created.apiKey.id, { enabled: false });
        expect((yield* apiKeys.verify(created.key)).valid).toBe(false);
      });
      yield* program().pipe(Effect.provide(Testing.apiKeyServiceLayer({ users: [keyOwner] })));
    }),
  );

  it.effect("seeds keys and applies config", () =>
    Effect.gen(function* () {
      const plaintext = "seeded_secret";
      const program = Effect.fn("seededKeys")(function* () {
        const apiKeys = yield* ApiKeyService;
        expect((yield* apiKeys.verify(plaintext)).valid).toBe(true);
        const created = yield* apiKeys.create("user-1");
        expect(created.key.startsWith("test_")).toBe(true);
      });
      yield* program().pipe(
        Effect.provide(
          Testing.apiKeyServiceLayer({
            users: [keyOwner],
            config: { defaultPrefix: "test_" },
            keys: [
              {
                id: "seed-1",
                start: "seeded",
                keyHash: sha256Hex(plaintext),
                userId: "user-1",
                enabled: true,
                metadata: {},
                createdAt: DateTime.makeUnsafe(0),
                updatedAt: DateTime.makeUnsafe(0),
              },
            ],
          }),
        ),
      );
    }),
  );

  it.effect("a key whose owner the UserStore does not find fails verify", () =>
    Effect.gen(function* () {
      const program = Effect.fn("orphanedKey")(function* () {
        const apiKeys = yield* ApiKeyService;
        const created = yield* apiKeys.create("no-such-user");
        expect(yield* apiKeys.verify(created.key)).toEqual({
          valid: false,
          error: "Invalid API key",
          reason: "invalid",
        });
        expect((yield* apiKeys.verifyWithRateLimit(created.key)).valid).toBe(false);
      });
      yield* program().pipe(Effect.provide(Testing.apiKeyServiceLayer({ users: [keyOwner] })));
    }),
  );

  it.effect("provides a RateLimitStore for verifyWithRateLimit", () =>
    Effect.gen(function* () {
      const program = Effect.fn("rateLimited")(function* () {
        const apiKeys = yield* ApiKeyService;
        const created = yield* apiKeys.create("user-1", {});
        expect((yield* apiKeys.verifyWithRateLimit(created.key)).valid).toBe(true);
      });
      yield* program().pipe(Effect.provide(Testing.apiKeyServiceLayer({ users: [keyOwner] })));
    }),
  );
});
