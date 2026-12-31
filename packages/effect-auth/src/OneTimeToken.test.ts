import { sha256Hex } from "./testing/Sha256.ts";
import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import { exemptFromSecondFactor } from "./email/EmailPassword.ts";
import { enrolledGate, testChallenge } from "./testing/SecondFactor.ts";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { Hooks } from "./Hooks.ts";
import {
  make as makeOneTimeTokenService,
  OneTimeTokenService,
  OneTimeTokenStore,
  redeemOneTimeTokenForSession,
  type OneTimeTokenRecord,
} from "./OneTimeToken.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import type * as Types from "./Types.ts";
import { UserStore } from "./UserStore.ts";
import { memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";

const oneTimeTokens = MutableHashMap.empty<string, OneTimeTokenRecord>();

const oneTimeTokenStore = {
  create: (record: OneTimeTokenRecord) =>
    Effect.sync(() => {
      MutableHashMap.set(oneTimeTokens, record.token, record);
      return record;
    }),

  get: (token: string) => Effect.sync(() => MutableHashMap.get(oneTimeTokens, token)),

  consume: (token: string) =>
    Effect.sync(() => {
      const found = Option.getOrNull(MutableHashMap.get(oneTimeTokens, token));
      MutableHashMap.remove(oneTimeTokens, token);
      return Option.fromNullishOr(found);
    }),

  delete: (token: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(oneTimeTokens, token);
    }),

  deleteByUserId: (userId: string) =>
    Effect.sync(() => {
      MutableHashMap.forEach(oneTimeTokens, (record, token) => {
        if (record.subject === userId) MutableHashMap.remove(oneTimeTokens, token);
      });
    }),
};

const makeTestContext = () =>
  Context.merge(Context.make(OneTimeTokenStore, oneTimeTokenStore), PlatformCrypto.context());

describe("OneTimeTokenService", () => {
  beforeEach(() => {
    MutableHashMap.clear(oneTimeTokens);
  });

  it.each([
    ["NaN, as Number() of an unset variable gives", Number.NaN],
    ["0", 0],
    ["a negative lifetime", -1],
    ["Infinity", Number.POSITIVE_INFINITY],
  ])("dies at build with LifetimeConfigError for expiresIn = %s", async (_label, expiresIn) => {
    // A NaN expiresAt never compares as past, so the token would never expire.
    const exit = await Effect.runPromiseExit(
      Effect.provide(makeOneTimeTokenService({ expiresIn }), makeTestContext()),
    );
    assert(Exit.isFailure(exit));
    expect(String(exit.cause)).toMatch(/LifetimeConfigError.*OneTimeTokenConfig\.expiresIn/s);
  });

  it.effect("dies on a per-token expiresIn that is not a positive lifetime", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.provide(
          Effect.flatMap(makeOneTimeTokenService({}), (service) =>
            service.generate("user-1", { expiresIn: Number.NaN }),
          ),
          makeTestContext(),
        ),
      );
      assert(Exit.isFailure(exit));
      expect(String(exit.cause)).toMatch(/LifetimeConfigError/);
      expect(MutableHashMap.size(oneTimeTokens)).toBe(0);
    }),
  );

  it.effect("should generate and verify a token (happy path)", () =>
    Effect.gen(function* () {
      const testContext = makeTestContext();

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* makeOneTimeTokenService({});

          const rawToken = yield* service.generate("user-1", {
            metadata: { purpose: "invite" },
          });

          expect(Predicate.isString(rawToken)).toBe(true);
          expect(rawToken.length).toBeGreaterThan(0);

          const result = yield* service.verify(rawToken);
          expect(result.subject).toBe("user-1");
          expect(result.metadata).toEqual({ purpose: "invite" });
        }),
        testContext,
      );

      // Token is consumed — store should be empty.
      expect(MutableHashMap.size(oneTimeTokens)).toBe(0);
    }),
  );

  it.effect("should generate without metadata", () =>
    Effect.gen(function* () {
      const testContext = makeTestContext();

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* makeOneTimeTokenService({});
          const rawToken = yield* service.generate("user-2");
          const result = yield* service.verify(rawToken);
          expect(result.subject).toBe("user-2");
          expect(result.metadata).toBeUndefined();
        }),
        testContext,
      );
    }),
  );

  it.effect("should store only the hash, not the raw token", () =>
    Effect.gen(function* () {
      const testContext = makeTestContext();
      let rawToken = "";

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* makeOneTimeTokenService({});
          rawToken = yield* service.generate("user-hash-check");
        }),
        testContext,
      );

      const stored = Array.from(MutableHashMap.values(oneTimeTokens))[0];
      expect(stored?.token).toBe(sha256Hex(rawToken));
      expect(stored?.token).not.toBe(rawToken);
    }),
  );

  it.effect("should reject reuse of a verified token", () =>
    Effect.gen(function* () {
      const testContext = makeTestContext();

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* makeOneTimeTokenService({});
          const rawToken = yield* service.generate("user-reuse");

          // First use succeeds.
          yield* service.verify(rawToken);

          // Second use should fail.
          return yield* Effect.result(service.verify(rawToken));
        }),
        testContext,
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OneTimeTokenError");
      expect(result.failure.message).toBe("Invalid or expired token");
    }),
  );

  it.effect("should reject an expired token", () =>
    Effect.gen(function* () {
      const testContext = makeTestContext();

      // Seed a pre-expired record directly into the store.
      const expiredHash = sha256Hex("expired-raw-token");
      MutableHashMap.set(oneTimeTokens, expiredHash, {
        token: expiredHash,
        subject: "user-expired",
        createdAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 20_000 }),
        expiresAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 10_000 }),
      });

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* makeOneTimeTokenService({});
          return yield* Effect.result(service.verify("expired-raw-token"));
        }),
        testContext,
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OneTimeTokenError");
      expect(result.failure.message).toBe("Invalid or expired token");
      // Expired token is consumed (deleted) on lookup — store must be empty.
      expect(MutableHashMap.size(oneTimeTokens)).toBe(0);
    }),
  );

  it.effect("should reject a completely unknown token (anti-enumeration)", () =>
    Effect.gen(function* () {
      const testContext = makeTestContext();

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* makeOneTimeTokenService({});
          return yield* Effect.result(service.verify("token-that-was-never-issued"));
        }),
        testContext,
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OneTimeTokenError");
      // Same generic message for all failure cases — no hint of why it failed.
      expect(result.failure.message).toBe("Invalid or expired token");
    }),
  );

  it.effect("should respect custom expiresIn config", () =>
    Effect.gen(function* () {
      const testContext = makeTestContext();

      // 1-second TTL — seed via generate so the record is in the store.

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* makeOneTimeTokenService({ expiresIn: 1_000 });
          const rawToken = yield* service.generate("user-ttl");
          // Check that the stored record has a short TTL.
          const hash = sha256Hex(rawToken);
          const stored = Option.getOrUndefined(MutableHashMap.get(oneTimeTokens, hash));
          assert(stored !== undefined, "the token is stored");
          expect(
            DateTime.toEpochMillis(stored.expiresAt) - DateTime.toEpochMillis(stored.createdAt),
          ).toBe(1_000);
        }),
        testContext,
      );
    }),
  );

  it.effect("should allow per-token expiresIn override", () =>
    Effect.gen(function* () {
      const testContext = makeTestContext();

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* makeOneTimeTokenService({ expiresIn: 60_000 });
          const rawToken = yield* service.generate("user-override", { expiresIn: 5_000 });
          const hash = sha256Hex(rawToken);
          const stored = Option.getOrUndefined(MutableHashMap.get(oneTimeTokens, hash));
          assert(stored !== undefined, "the token is stored");
          expect(
            DateTime.toEpochMillis(stored.expiresAt) - DateTime.toEpochMillis(stored.createdAt),
          ).toBe(5_000);
        }),
        testContext,
      );
    }),
  );
});

describe("redeemOneTimeTokenForSession", () => {
  const users = MutableHashMap.empty<string, Types.User>();
  const sessions = MutableHashMap.empty<string, Types.Session>();

  const services = Layer.mergeAll(
    OneTimeTokenService.layer(),
    SessionService.layer({ sessionExpiresIn: { activePeriod: 86_400_000, idlePeriod: 3_600_000 } }),
  ).pipe(
    Layer.provideMerge(
      Layer.mergeAll(
        Layer.succeed(OneTimeTokenStore)(oneTimeTokenStore),
        Layer.succeed(SessionStore)({
          create: (session) =>
            Effect.sync(() => (MutableHashMap.set(sessions, session.id, session), session)),
          get: (id) => Effect.sync(() => MutableHashMap.get(sessions, id)),
          update: (session) =>
            Effect.sync(() => (MutableHashMap.set(sessions, session.id, session), session)),
          setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
            memorySessionStore(sessions).setAttributes(sessionId, update),
          touch: (sessionId: string, touch: SessionTouch) =>
            memorySessionStore(sessions).touch(sessionId, touch),
          delete: (id) => Effect.sync(() => void MutableHashMap.remove(sessions, id)),
          deleteByUserId: () => Effect.void,
          listByUserId: () => Effect.succeed([]),
        }),
        Layer.succeed(UserStore)({
          get: (id) => Effect.sync(() => MutableHashMap.get(users, id)),
        }),
        Hooks.Default,
      ),
    ),
  );

  beforeEach(() => {
    MutableHashMap.clear(oneTimeTokens);
    MutableHashMap.clear(users);
    MutableHashMap.clear(sessions);
    const now = DateTime.nowUnsafe();
    MutableHashMap.set(users, "u-1", { id: "u-1", createdAt: now, updatedAt: now, attributes: {} });
  });

  it.effect("mints a session for a token whose user exists", () =>
    Effect.gen(function* () {
      const subject = yield* Effect.gen(function* () {
        const rawToken = yield* (yield* OneTimeTokenService).generate("u-1");

        return (yield* redeemOneTimeTokenForSession(rawToken)).subject;
      }).pipe(Effect.provide(services));
      expect(subject).toBe("u-1");
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );

  it.effect(
    "answers a second-factor challenge, and no session, for a user the gate requires one of",
    () =>
      Effect.gen(function* () {
        const challenged: Array<string> = [];
        const redeem = Effect.fn("redeem")(function* () {
          const rawToken = yield* (yield* OneTimeTokenService).generate("u-1");
          return yield* redeemOneTimeTokenForSession(rawToken);
        });

        const gated = yield* redeem().pipe(
          Effect.provide(Layer.merge(services, enrolledGate(challenged))),
        );
        expect(gated.secondFactor).toEqual(testChallenge);
        expect(gated.token).toBeUndefined();
        expect(challenged).toEqual(["u-1"]);
        expect(MutableHashMap.size(sessions)).toBe(0);

        const exempt = yield* redeem().pipe(
          Effect.provide(
            Layer.mergeAll(
              services,
              enrolledGate(challenged),
              exemptFromSecondFactor("one-time-token"),
            ),
          ),
        );
        expect(exempt.session?.userId).toBe("u-1");
        expect(MutableHashMap.size(sessions)).toBe(1);
      }),
  );

  it.effect("refuses a token whose user was deleted after issue, as an unknown token", () =>
    Effect.gen(function* () {
      const result = yield* Effect.gen(function* () {
        const rawToken = yield* (yield* OneTimeTokenService).generate("u-1");
        MutableHashMap.remove(users, "u-1");
        return yield* Effect.result(redeemOneTimeTokenForSession(rawToken));
      }).pipe(Effect.provide(services));
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OneTimeTokenError");
      expect(result.failure.message).toBe("Invalid or expired token");
      expect(MutableHashMap.size(sessions)).toBe(0);
      // The token was consumed: a recreated user cannot be signed in with it.
      expect(MutableHashMap.size(oneTimeTokens)).toBe(0);
    }),
  );
});
