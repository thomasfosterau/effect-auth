import { sha256Hex } from "../testing/Sha256.ts";
import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Array from "effect/Array";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as TestClock from "effect/testing/TestClock";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Option from "effect/Option";
import { type AuthenticateAttempt, Hooks } from "../Hooks.ts";
import { authenticateGate } from "../testing/AuthenticateGate.ts";
import { testCryptoContext } from "../testing/TestCrypto.ts";
import { OtpSecondFactorStore, type OtpSecondFactorRecord } from "./OtpSecondFactor.ts";
import * as OtpSecondFactor from "./OtpSecondFactor.ts";
import { make, SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { memorySsoSessionStore, type SsoSession, SsoSessionStore } from "../SsoSession.ts";
import { AuthError } from "../Errors.ts";
import { UserStore } from "../UserStore.ts";
import type { Session, SessionConfig, User } from "../Types.ts";
import { memorySessionStore } from "../testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "../SessionStore.ts";

// The `index`th item a test double recorded; a missing one fails the test.
const recorded = <A>(items: ReadonlyArray<A>, index = 0): A => {
  const item = items[index];
  assert(item !== undefined, `expected a recorded item at index ${index}`);
  return item;
};

// ---------------------------------------------------------------------------
// In-memory stores
// ---------------------------------------------------------------------------

const otpRecords = MutableHashMap.empty<string, OtpSecondFactorRecord>(); // key: pendingToken
const sessions = MutableHashMap.empty<string, Session>();
const users = MutableHashMap.empty<string, User>();

const otpStore = {
  create: (record: OtpSecondFactorRecord) =>
    Effect.sync(() => {
      MutableHashMap.set(otpRecords, record.pendingToken, record);
      return record;
    }),

  get: (pendingToken: string) => Effect.sync(() => MutableHashMap.get(otpRecords, pendingToken)),

  update: (record: OtpSecondFactorRecord) =>
    Effect.sync(() => {
      MutableHashMap.set(otpRecords, record.pendingToken, record);
      return record;
    }),

  incrementAttempts: (pendingToken: string) =>
    Effect.sync(() => {
      return Option.map(MutableHashMap.get(otpRecords, pendingToken), (record) => {
        MutableHashMap.set(otpRecords, pendingToken, { ...record, attempts: record.attempts + 1 });
        return record.attempts + 1;
      });
    }),

  delete: (pendingToken: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(otpRecords, pendingToken);
    }),

  consume: (pendingToken: string) =>
    Effect.sync(() => {
      const found = MutableHashMap.get(otpRecords, pendingToken);
      MutableHashMap.remove(otpRecords, pendingToken);
      return found;
    }),
};

const sessionStore = {
  create: (session: Session) =>
    Effect.sync(() => {
      MutableHashMap.set(sessions, session.id, session);
      return session;
    }),
  get: (id: string) => Effect.sync(() => MutableHashMap.get(sessions, id)),
  update: (session: Session) =>
    Effect.sync(() => {
      MutableHashMap.set(sessions, session.id, session);
      return session;
    }),
  setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
    memorySessionStore(sessions).setAttributes(sessionId, update),
  touch: (sessionId: string, touch: SessionTouch) =>
    memorySessionStore(sessions).touch(sessionId, touch),
  delete: (id: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(sessions, id);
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

const userStore = {
  get: (userId: string) => Effect.sync(() => MutableHashMap.get(users, userId)),
};

const sessionConfig: SessionConfig = {
  sessionExpiresIn: {
    activePeriod: 1000 * 60 * 60 * 24,
    idlePeriod: 1000 * 60 * 60 * 12,
  },
};

const makeTestContext = async () => {
  const sessionManager = await Effect.runPromise(
    Effect.provide(
      make(sessionConfig),
      Context.merge(
        Context.merge(Context.make(SessionStore, sessionStore), Context.make(UserStore, userStore)),
        testCryptoContext(),
      ),
    ).pipe(Effect.provide(Hooks.Default)),
  );

  return Context.merge(
    Context.merge(
      Context.make(SessionService, sessionManager),
      Context.make(OtpSecondFactorStore, otpStore),
    ),
    testCryptoContext(),
  );
};

// ---------------------------------------------------------------------------
// Test data
// ---------------------------------------------------------------------------

const testUser: User = {
  id: "user-otp-1",
  createdAt: DateTime.nowUnsafe(),
  updatedAt: DateTime.nowUnsafe(),
  attributes: {},
};

beforeEach(() => {
  MutableHashMap.clear(otpRecords);
  MutableHashMap.clear(sessions);
  MutableHashMap.set(users, testUser.id, testUser);
});

// ---------------------------------------------------------------------------
// OtpSecondFactorService
// ---------------------------------------------------------------------------

type Links = typeof SsoSessionStore.Service;

/** The link an SSO sign-in left for the challenge `token`. */
const linked = (token: string, endedAt?: DateTime.Utc): SsoSession => ({
  id: `challenge:${sha256Hex(token)}`,
  providerId: "acme",
  userId: testUser.id,
  subject: "ada",
  sid: "_s1",
  createdAt: DateTime.makeUnsafe(0),
  expiresAt: DateTime.makeUnsafe("9999-01-01T00:00:00Z"),
  ...(endedAt !== undefined && { endedAt }),
});

describe("OtpSecondFactorService", () => {
  it.effect("begin sends the OTP and returns a pending challenge", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());

      const challenge = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            sendOtp: (user, otp) =>
              Effect.sync(() => {
                sentOtps.push({ user, otp });
              }),
          });
          return yield* service.begin(testUser);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(challenge.token).toBeDefined();
      expect(DateTime.toEpochMillis(challenge.expiresAt)).toBeGreaterThan(
        DateTime.toEpochMillis(yield* DateTime.now),
      );
      expect(sentOtps).toHaveLength(1);
      expect(recorded(sentOtps).user.id).toBe(testUser.id);
      expect(recorded(sentOtps).otp).toMatch(/^\d{6}$/);
      // Only the hash is stored
      const stored = Option.getOrUndefined(
        MutableHashMap.get(otpRecords, sha256Hex(challenge.token)),
      );
      assert(stored !== undefined, "the challenge stored an OTP record");
      expect(stored.otpHash).not.toBe(recorded(sentOtps).otp);
      expect(stored.attempts).toBe(0);
    }),
  );

  it.effect("verify with the correct OTP creates a session", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            sendOtp: (user, otp) =>
              Effect.sync(() => {
                sentOtps.push({ user, otp });
              }),
          });
          const challenge = yield* service.begin(testUser);
          return yield* service.verify(challenge.token, recorded(sentOtps).otp);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result.userId).toBe(testUser.id);
      expect(result.session.userId).toBe(testUser.id);
      // Pending record consumed
      expect(MutableHashMap.size(otpRecords)).toBe(0);
    }),
  );

  it.effect("challenge is single-use: second verify after success fails", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            sendOtp: (user, otp) =>
              Effect.sync(() => {
                sentOtps.push({ user, otp });
              }),
          });
          const challenge = yield* service.begin(testUser);
          yield* service.verify(challenge.token, recorded(sentOtps).otp);
          return yield* Effect.result(service.verify(challenge.token, recorded(sentOtps).otp));
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OtpSecondFactorError");
    }),
  );

  it.effect("verify with a wrong OTP fails and increments attempts", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            sendOtp: (user, otp) =>
              Effect.sync(() => {
                sentOtps.push({ user, otp });
              }),
          });
          const challenge = yield* service.begin(testUser);
          return yield* Effect.result(service.verify(challenge.token, "000000"));
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OtpSecondFactorError");
      // Attempt counter incremented, record still present
      const stored = globalThis.Array.from(MutableHashMap.values(otpRecords))[0];
      expect(stored?.attempts).toBe(1);
    }),
  );

  it.effect("locks out after maxAttempts wrong guesses", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            maxAttempts: 3,
            sendOtp: (user, otp) =>
              Effect.sync(() => {
                sentOtps.push({ user, otp });
              }),
          });
          const challenge = yield* service.begin(testUser);

          const r1 = yield* Effect.result(service.verify(challenge.token, "000001"));
          const r2 = yield* Effect.result(service.verify(challenge.token, "000002"));
          const r3 = yield* Effect.result(service.verify(challenge.token, "000003"));

          expect(r1._tag).toBe("Failure");
          expect(r2._tag).toBe("Failure");
          // Third attempt exhausts limit and deletes the record
          expect(r3._tag).toBe("Failure");
          assert(Result.isFailure(r3));
          expect(r3.failure._tag).toBe("OtpSecondFactorError");
          expect(r3.failure.message).toContain("attempts");
          expect(MutableHashMap.size(otpRecords)).toBe(0);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("compares at most maxAttempts of a concurrent burst of guesses", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());
      // Reads that yield, as a database round trip does: every guess reads the
      // challenge before any of them is counted.
      const slowStore: typeof OtpSecondFactorStore.Service = {
        ...otpStore,
        get: (token) => Effect.tap(otpStore.get(token), () => Effect.yieldNow),
      };

      const outcomes = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            maxAttempts: 3,
            sendOtp: (user, otp) => Effect.sync(() => void sentOtps.push({ user, otp })),
          }).pipe(Effect.provideService(OtpSecondFactorStore, slowStore));
          const challenge = yield* service.begin(testUser);
          const otp = recorded(sentOtps).otp;
          const wrong = otp === "000000" ? "000001" : "000000";
          // Nine wrong guesses, then the right one.
          const guesses = [...globalThis.Array.from({ length: 9 }, () => wrong), otp];
          return yield* Effect.forEach(
            guesses,
            (guess) => Effect.result(service.verify(challenge.token, guess)),
            { concurrency: "unbounded" },
          );
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      // The right guess came after the cap, so it was refused uncompared.
      expect(outcomes.filter(Result.isSuccess)).toHaveLength(0);
      expect(MutableHashMap.size(otpRecords)).toBe(0);
    }),
  );

  it.effect("issues one session for concurrent submissions of the right code", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());
      const slowStore: typeof OtpSecondFactorStore.Service = {
        ...otpStore,
        get: (token) => Effect.tap(otpStore.get(token), () => Effect.yieldNow),
      };

      const outcomes = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            maxAttempts: 3,
            sendOtp: (user, otp) => Effect.sync(() => void sentOtps.push({ user, otp })),
          }).pipe(Effect.provideService(OtpSecondFactorStore, slowStore));
          const challenge = yield* service.begin(testUser);
          const otp = recorded(sentOtps).otp;
          return yield* Effect.forEach(
            [otp, otp, otp],
            (guess) => Effect.result(service.verify(challenge.token, guess)),
            { concurrency: "unbounded" },
          );
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(outcomes.filter(Result.isSuccess)).toHaveLength(1);
      expect(MutableHashMap.size(otpRecords)).toBe(0);
    }),
  );

  it.effect("runs beforeAuthenticate unkeyed for an unknown or expired challenge", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());
      const seen: Array<AuthenticateAttempt> = [];

      const outcomes = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            expiresIn: 1,
            sendOtp: (user, otp) => Effect.sync(() => void sentOtps.push({ user, otp })),
          });
          const unknown = yield* Effect.flip(service.verify("no-such-challenge", "123456"));
          const challenge = yield* service.begin(testUser);
          yield* TestClock.adjust("5 millis");
          const expired = yield* Effect.flip(
            service.verify(challenge.token, recorded(sentOtps).otp),
          );

          return [unknown._tag, expired._tag];
        }),
        testContext,
      ).pipe(Effect.provide(authenticateGate(seen, false)));

      expect(outcomes).toEqual(["OtpSecondFactorError", "OtpSecondFactorError"]);
      expect(seen).toEqual([{ method: "second-factor" }, { method: "second-factor" }]);
    }),
  );

  it.effect("verify fails when the challenge has expired", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            expiresIn: 1, // 1 ms → immediately expired
            sendOtp: (user, otp) =>
              Effect.sync(() => {
                sentOtps.push({ user, otp });
              }),
          });
          const challenge = yield* service.begin(testUser);
          yield* TestClock.adjust("5 millis");
          return yield* Effect.result(service.verify(challenge.token, recorded(sentOtps).otp));
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("OtpSecondFactorError");
      expect(result.failure.message).toContain("expired");
      // Expired pending record must be eagerly deleted
      expect(MutableHashMap.size(otpRecords)).toBe(0);
    }),
  );

  it.effect("respects a custom OTP length", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            otpLength: 8,
            sendOtp: (user, otp) =>
              Effect.sync(() => {
                sentOtps.push({ user, otp });
              }),
          });
          return yield* service.begin(testUser);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(recorded(sentOtps).otp).toMatch(/^\d{8}$/);
    }),
  );

  it.effect("OTP-second-factor full sign-in round-trip", () =>
    Effect.gen(function* () {
      const sentOtps: Array<{ user: User; otp: string }> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* OtpSecondFactor.make({
            sendOtp: (user, otp) =>
              Effect.sync(() => {
                sentOtps.push({ user, otp });
              }),
          });

          // Step 1: begin second factor (simulates what the gate's begin() does)
          const challenge = yield* service.begin(testUser);
          expect(challenge.token).toBeDefined();
          expect(sentOtps).toHaveLength(1);

          // Step 2: verify with the delivered OTP
          const result = yield* service.verify(challenge.token, recorded(sentOtps).otp, {
            sessionAttributes: { device: "mobile" },
          });

          expect(result.userId).toBe(testUser.id);
          expect(result.session.userId).toBe(testUser.id);
          expect(result.session.attributes).toMatchObject({ device: "mobile" });
          expect(MutableHashMap.size(otpRecords)).toBe(0);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  describe("after an SSO sign-in", () => {
    const redeem = Effect.fn(function* (
      endedAt?: DateTime.Utc,
      wrap: (store: Links) => Links = (store) => store,
    ) {
      const links = MutableHashMap.empty<string, SsoSession>();
      const sent: Array<string> = [];
      const testContext = yield* Effect.promise(() => makeTestContext());
      const result = yield* Effect.gen(function* () {
        const service = yield* OtpSecondFactor.make({
          sendOtp: (_user, otp) => Effect.sync(() => void sent.push(otp)),
        });
        const challenge = yield* service.begin(testUser);
        const link = linked(challenge.token, endedAt);
        MutableHashMap.set(links, link.id, link);
        return yield* Effect.result(service.verify(challenge.token, recorded(sent)));
      }).pipe(
        Effect.provideService(SsoSessionStore, wrap(memorySsoSessionStore(links))),
        Effect.provide(testContext),
        Effect.provide(Hooks.Default),
      );

      return { links, result };
    });

    it.effect("moves the challenge's link to the session", () =>
      Effect.gen(function* () {
        const { links, result } = yield* redeem();
        assert(Result.isSuccess(result));
        expect(Array.fromIterable(MutableHashMap.values(links))).toEqual([
          { ...linked(""), id: result.success.session.id },
        ]);
      }),
    );

    it.effect("refuses a challenge whose sign-in the identity provider ended", () =>
      Effect.gen(function* () {
        const { links, result } = yield* redeem(DateTime.makeUnsafe(1));
        assert(Result.isFailure(result));
        expect(result.failure.message).toMatch(/identity provider ended/);
        expect(MutableHashMap.size(sessions)).toBe(0);
        expect(MutableHashMap.size(links)).toBe(0);
      }),
    );

    it.effect("ends the session when its link cannot be written", () =>
      Effect.gen(function* () {
        const { result } = yield* redeem(undefined, (store) => ({
          ...store,
          record: () => Effect.fail(new AuthError({ message: "store down" })),
        }));
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("AuthError");
        expect(MutableHashMap.size(sessions)).toBe(0);
      }),
    );
  });
});
