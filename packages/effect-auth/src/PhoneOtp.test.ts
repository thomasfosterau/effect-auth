import { assert, describe, expect, beforeEach, afterEach, vi } from "vite-plus/test";
import { it } from "@effect/vitest";
import { type RateLimitEntry, RateLimitStore } from "./RateLimit.ts";
import { memoryRateLimitStore } from "./testing/MemoryStores.ts";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import { exemptFromSecondFactor } from "./email/EmailPassword.ts";
import { enrolledGate, testChallenge } from "./testing/SecondFactor.ts";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { SecureRandom } from "effect/crypto";
import { testCryptoContext, type TestCryptoServices, testPepper } from "./testing/TestCrypto.ts";
import {
  getPhoneNumber,
  type PhoneOtpRecord,
  type PhoneOtpPurpose,
  type PhoneOtpCreateUserInput,
  PhoneOtpStore,
  PhoneOtpUserStore,
} from "./PhoneOtp.ts";
import * as PhoneOtp from "./PhoneOtp.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "./Identifier.ts";
import { SessionStore } from "./SessionStore.ts";
import { SessionService, make as makeSessionService } from "./SessionService.ts";
import { UserStore } from "./UserStore.ts";
import { type AuthenticateAttempt, Hooks } from "./Hooks.ts";
import { RateLimitError } from "./Errors.ts";
import { authenticateGate } from "./testing/AuthenticateGate.ts";
import type * as Types from "./Types.ts";
import {
  advanceTime,
  sendTwice,
  observable,
  type RecordState,
  runVerifySequence,
  verifySequences,
  wrongCode,
  recordingOtpFailures,
  zeroCrypto,
} from "./testing/Passwordless.ts";
import { inlineDeliveryScheduler } from "./testing/Delivery.ts";
import { memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";
import { definedKeys } from "./DefinedKeys.ts";

/** The no-op hooks, with the detached sends run in place so a test reads them on return. */
const TestHooks = Layer.merge(Hooks.Default, inlineDeliveryScheduler);

// The `index`th item a test double recorded; a missing one fails the test.
const recorded = <A>(items: ReadonlyArray<A>, index = 0): A => {
  const item = items[index];
  assert(item !== undefined, `expected a recorded item at index ${index}`);
  return item;
};

// --- in-memory state ---------------------------------------------------------
const users = MutableHashMap.empty<string, Types.User>();
const identifierRecords = MutableHashMap.empty<string, Identifier>();
const records = MutableHashMap.empty<string, PhoneOtpRecord>();
/** Each phone number + purpose pair's failure budget. */
const otpFailures = MutableHashMap.empty<string, Types.OtpFailures>();
const sessions = MutableHashMap.empty<string, Types.Session>();
let seq = 0;

const identifiers = memoryIdentifierStore(identifierRecords);

const sentOtps: Array<{ phoneNumber: string; otp: string; purpose: PhoneOtpPurpose }> = [];

const key = (phone: string, purpose: PhoneOtpPurpose) => `${phone}:${purpose}`;

/** The name of each `PhoneOtpStore` call, in order. */
const storeOps: string[] = [];

const phoneOtpStore: typeof PhoneOtpStore.Service = {
  upsert: (record) =>
    Effect.sync(() => {
      storeOps.push("upsert");
      MutableHashMap.set(records, key(record.phoneNumber, record.purpose), record);
      return record;
    }),
  get: (phone, purpose) =>
    Effect.sync(() => {
      storeOps.push("get");
      return MutableHashMap.get(records, key(phone, purpose));
    }),
  delete: (phone, purpose) =>
    Effect.sync(() => {
      storeOps.push("delete");
      MutableHashMap.remove(records, key(phone, purpose));
    }),
  consume: (phone, purpose) =>
    Effect.sync(() => {
      storeOps.push("consume");
      const found = MutableHashMap.get(records, key(phone, purpose));
      MutableHashMap.remove(records, key(phone, purpose));
      return found;
    }),
  incrementAttempts: (phone, purpose) =>
    Effect.sync(() => {
      storeOps.push("incrementAttempts");
      const record = Option.getOrUndefined(MutableHashMap.get(records, key(phone, purpose)));
      if (!record) return Option.fromNullishOr(0);
      const updated = { ...record, attempts: record.attempts + 1 };
      MutableHashMap.set(records, key(phone, purpose), updated);
      return Option.fromNullishOr(updated.attempts);
    }),
  ...recordingOtpFailures<PhoneOtpPurpose>(otpFailures, storeOps),
};

/** The `identifier` each `createUser` call was given. */
const createdWith: Array<PhoneOtpCreateUserInput["identifier"]> = [];

const phoneOtpUserStore: typeof PhoneOtpUserStore.Service = {
  createUser: (input) =>
    Effect.sync(() => {
      createdWith.push(input.identifier);
      const now = DateTime.nowUnsafe();
      const user: Types.User = {
        id: `user-${++seq}`,
        ...(input.name !== undefined && { name: input.name }),
        createdAt: now,
        updatedAt: now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      return { user, created: true };
    }),
};

// Seed an existing user with a phone identifier (the phone number lives in the
// identifier store now, not on the user record).
const seedPhoneUser = (phoneNumber: string, verified: boolean): Types.User => {
  const now = DateTime.nowUnsafe();
  const user: Types.User = {
    id: `user-${++seq}`,
    createdAt: now,
    updatedAt: now,
    attributes: {},
  };
  MutableHashMap.set(users, user.id, user);
  const identifier = makeIdentifier({
    userId: user.id,
    type: "phone",
    value: phoneNumber,
    verified,
    ...definedKeys({ verifiedAt: verified ? now : undefined }),
    now: DateTime.nowUnsafe(),
  });
  MutableHashMap.set(identifierRecords, identifier.id, identifier);
  return user;
};

const sessionStore: typeof SessionStore.Service = {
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
  deleteByUserId: (userId) =>
    Effect.sync(() => {
      MutableHashMap.forEach(sessions, (session, id) => {
        if (session.userId === userId) MutableHashMap.remove(sessions, id);
      });
    }),
  listByUserId: (userId) =>
    Effect.sync(() =>
      Array.fromIterable(MutableHashMap.values(sessions)).filter(
        (value) => value.userId === userId,
      ),
    ),
};

const userStore: typeof UserStore.Service = {
  get: (userId) => Effect.sync(() => MutableHashMap.get(users, userId)),
};

const sessionConfig: Types.SessionConfig = {
  sessionExpiresIn: { activePeriod: 1000 * 60 * 60 * 24, idlePeriod: 1000 * 60 * 60 * 12 },
};

const makeTestContext = async (
  rateLimits: MutableHashMap.MutableHashMap<string, RateLimitEntry> = MutableHashMap.empty(),
) => {
  const sessionManager = await Effect.runPromise(
    Effect.provide(
      makeSessionService(sessionConfig),
      Context.merge(
        Context.merge(Context.make(SessionStore, sessionStore), Context.make(UserStore, userStore)),
        testCryptoContext(),
      ),
    ).pipe(Effect.provide(TestHooks)),
  );
  return Context.add(
    Context.merge(
      Context.merge(
        Context.make(SessionService, sessionManager),
        Context.merge(
          Context.make(IdentifierStore, identifiers),
          Context.make(UserStore, userStore),
        ),
      ),
      Context.merge(
        Context.merge(
          Context.make(PhoneOtpStore, phoneOtpStore),
          Context.make(PhoneOtpUserStore, phoneOtpUserStore),
        ),
        testCryptoContext(),
      ),
    ),
    RateLimitStore,
    memoryRateLimitStore(rateLimits),
  );
};

const recordingSend = (phoneNumber: string, otp: string, purpose: PhoneOtpPurpose) =>
  Effect.sync(() => void sentOtps.push({ phoneNumber, otp, purpose }));

const phoneNumberOf = (userId: string) => getPhoneNumber(identifiers, userId);

describe("PhoneOtpService", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(records);
    MutableHashMap.clear(otpFailures);
    MutableHashMap.clear(sessions);
    sentOtps.length = 0;
    storeOps.length = 0;
    seq = 0;
    createdWith.length = 0;
  });

  it.effect("sends a numeric OTP and stores only its hash", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
          yield* service.send("+15551230000", "sign-in");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentOtps).toHaveLength(1);
      const otp = recorded(sentOtps).otp;
      expect(otp).toMatch(/^\d{8}$/);
      const record = Option.getOrUndefined(MutableHashMap.get(records, "+15551230000:sign-in"));
      expect(record?.otpHash).toBe(testPepper(otp));
      expect(record?.attempts).toBe(0);
    }),
  );

  it.effect(
    "refuses a number not in E.164 form by default, before anything is stored or sent",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const errors = yield* Effect.gen(function* () {
          const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
          return yield* Effect.forEach(
            ["+1 555 123 0000", "15551230000", "+0555123"],
            (spelling) => Effect.flip(service.send(spelling, "sign-in")),
            { concurrency: 1 },
          );
        }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));

        expect(errors.map((error) => error._tag)).toEqual([
          "InvalidInputError",
          "InvalidInputError",
          "InvalidInputError",
        ]);
        expect(sentOtps).toHaveLength(0);
        expect(MutableHashMap.size(records)).toBe(0);
      }),
  );

  it.effect("signs in a new user, creating a verified phone identifier + session", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const result = yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
        yield* service.send("+15551231111", "sign-in");
        return yield* service.signIn("+15551231111", recorded(sentOtps).otp, {
          sessionAttributes: { device: "cli" },
        });
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));

      expect(yield* phoneNumberOf(result.user.id)).toEqual(Option.some("+15551231111"));
      const identifier = yield* identifiers.getByValue("phone", "+15551231111");
      expect(Option.getOrUndefined(identifier)?.userId).toBe(result.user.id);
      expect(Option.getOrUndefined(identifier)?.verified).toBe(true);
      // The store was handed the number to create the user with.
      expect(createdWith).toEqual([
        {
          type: "phone",
          value: "+15551231111",
          verified: true,
          verifiedAt: expect.objectContaining({ _tag: "Utc" }),
        },
      ]);
      expect(result.session?.userId).toBe(result.user.id);
    }),
  );

  it.effect(
    "answers a second-factor challenge, and no session, for a user the gate requires one of",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const user = seedPhoneUser("+15551235555", true);
        const challenged: Array<string> = [];
        const signIn = Effect.gen(function* () {
          const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
          yield* service.send("+15551235555", "sign-in");
          return yield* service.signIn("+15551235555", recorded(sentOtps).otp);
        }).pipe(Effect.provide(testContext));

        const gated = yield* signIn.pipe(
          Effect.provide(Layer.merge(TestHooks, enrolledGate(challenged))),
        );
        expect(gated.secondFactor).toEqual(testChallenge);
        expect(gated.session).toBeUndefined();
        expect(challenged).toEqual([user.id]);
        expect(MutableHashMap.size(sessions)).toBe(0);

        sentOtps.length = 0;
        const exempt = yield* signIn.pipe(
          Effect.provide(
            Layer.mergeAll(
              TestHooks,
              enrolledGate(challenged),
              exemptFromSecondFactor("phone-otp"),
            ),
          ),
        );
        expect(exempt.secondFactor).toBeUndefined();
        expect(exempt.session?.userId).toBe(user.id);
      }),
  );

  it.effect("runs beforeAuthenticate with the resolved user before the code is checked", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const user = seedPhoneUser("+15551234444", true);
      const seen: Array<AuthenticateAttempt> = [];

      const refused = yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
        yield* service.send("+15551234444", "sign-in");
        return yield* Effect.flip(service.signIn("+15551234444", recorded(sentOtps).otp));
      }).pipe(Effect.provide(testContext), Effect.provide(authenticateGate(seen, true)));

      expect(refused).toBeInstanceOf(RateLimitError);
      expect(seen).toEqual([
        {
          method: "phone-otp",
          identifier: { type: "phone", value: "+15551234444" },
          userId: user.id,
        },
      ]);
      // Refused before the code was checked: the code is neither spent nor counted.
      expect(
        Option.getOrUndefined(MutableHashMap.get(records, "+15551234444:sign-in"))?.attempts,
      ).toBe(0);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect(
    "counts no failure against the number when beforeAuthenticate refuses a wrong code",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const seen: Array<AuthenticateAttempt> = [];

        yield* Effect.gen(function* () {
          const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
          yield* service.send("+15551234445", "sign-in");
          yield* Effect.flip(service.signIn("+15551234445", wrongCode));
        }).pipe(Effect.provide(testContext), Effect.provide(authenticateGate(seen, true)));

        // The hook refused before the code was checked: no attempt, no failure budget.
        expect(seen).toHaveLength(1);
        expect(
          Option.getOrUndefined(MutableHashMap.get(records, "+15551234445:sign-in"))?.attempts,
        ).toBe(0);
        expect(MutableHashMap.size(otpFailures)).toBe(0);
      }),
  );

  it.effect("signs in an existing user without creating a new one", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      // Seed an existing phone user.
      seedPhoneUser("+15551232222", true);
      const before = MutableHashMap.size(users);

      const result = yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
        yield* service.send("+15551232222", "sign-in");
        return yield* service.signIn("+15551232222", recorded(sentOtps).otp);
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));

      expect(MutableHashMap.size(users)).toBe(before);
      expect(yield* phoneNumberOf(result.user.id)).toEqual(Option.some("+15551232222"));
    }),
  );

  it.effect("rejects a replayed OTP (one-time use)", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const result = yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
        yield* service.send("+15551233333", "sign-in");
        const otp = recorded(sentOtps).otp;
        yield* service.signIn("+15551233333", otp);
        return yield* Effect.result(service.signIn("+15551233333", otp));
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));
      expect(result._tag).toBe("Failure");
    }),
  );

  it.effect("rejects expired OTPs and deletes the record", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      MutableHashMap.set(records, "+15551234444:sign-in", {
        phoneNumber: "+15551234444",
        otpHash: testPepper("123456"),
        purpose: "sign-in",
        attempts: 0,
        createdAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 10_000 }),
        expiresAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 1 }),
      });
      const result = yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
        return yield* Effect.result(service.signIn("+15551234444", "123456"));
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));
      expect(result._tag).toBe("Failure");
      expect(MutableHashMap.has(records, "+15551234444:sign-in")).toBe(false);
    }),
  );

  it.effect("enforces the attempt limit then invalidates the code", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const outcome = yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({ sendOtp: recordingSend, maxAttempts: 3 });
        yield* service.send("+15551235555", "sign-in");
        const firstResult = yield* Effect.result(service.signIn("+15551235555", "000000"));
        const secondResult = yield* Effect.result(service.signIn("+15551235555", "000001"));
        const thirdResult = yield* Effect.result(service.signIn("+15551235555", "000002"));
        const real = yield* Effect.result(service.signIn("+15551235555", recorded(sentOtps).otp));

        return [firstResult._tag, secondResult._tag, thirdResult._tag, real._tag];
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));
      expect(outcome).toEqual(["Failure", "Failure", "Failure", "Failure"]);
    }),
  );

  it.effect(
    "does not create a user or send when sign-up is disabled and no user exists, storing a marker",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        yield* Effect.gen(function* () {
          const service = yield* PhoneOtp.make({
            sendOtp: recordingSend,
            disableSignUp: true,
          });
          yield* service.send("+15551236666", "sign-in");
        }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));
        expect(sentOtps).toHaveLength(0);
        // An undelivered marker record stands in for the code.
        expect(
          Option.getOrUndefined(MutableHashMap.get(records, "+15551236666:sign-in"))?.attempts,
        ).toBe(0);
        expect(MutableHashMap.size(users)).toBe(0);
      }),
  );

  it.effect(
    "runs beforeAuthenticate keyed on the signed-in user before checking a verification code",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const created = seedPhoneUser("+15551237778", false);
        const seen: Array<AuthenticateAttempt> = [];

        const refused = yield* Effect.gen(function* () {
          const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
          yield* service.send("+15551237778", "phone-verification");
          return yield* Effect.flip(
            service.verifyPhoneNumber(created.id, "+15551237778", recorded(sentOtps).otp),
          );
        }).pipe(Effect.provide(testContext), Effect.provide(authenticateGate(seen, true)));

        expect(refused).toBeInstanceOf(RateLimitError);
        expect(seen).toEqual([
          {
            method: "phone-otp",
            identifier: { type: "phone", value: "+15551237778" },
            userId: created.id,
          },
        ]);
        // Refused before the code was checked: not spent, not counted.
        expect(
          Option.getOrUndefined(MutableHashMap.get(records, "+15551237778:phone-verification"))
            ?.attempts,
        ).toBe(0);
      }),
  );

  it.effect("verifies an existing user's phone number", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const created = seedPhoneUser("+15551237777", false);

      const updated = yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({ sendOtp: recordingSend });
        yield* service.send("+15551237777", "phone-verification");
        return yield* service.verifyPhoneNumber(created.id, "+15551237777", recorded(sentOtps).otp);
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));
      expect(updated.id).toBe(created.id);
      const identifier = yield* identifiers.getByValue("phone", "+15551237777");
      expect(Option.getOrUndefined(identifier)?.userId).toBe(created.id);
      expect(Option.getOrUndefined(identifier)?.verified).toBe(true);
    }),
  );

  it.effect("applies the normalizePhoneNumber hook for storage and lookup", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const result = yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({
          sendOtp: recordingSend,
          normalizePhoneNumber: (raw) => Effect.succeed(raw.replace(/[^\d+]/g, "")),
        });
        yield* service.send("+1 (555) 123-8888", "sign-in");
        return yield* service.signIn("+15551238888", recorded(sentOtps).otp);
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));
      expect(yield* phoneNumberOf(result.user.id)).toEqual(Option.some("+15551238888"));
    }),
  );

  it.effect("fails with ResendTooSoonError when a resend is within the cooldown window", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const result = yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({
          sendOtp: recordingSend,
          resendCooldown: 60_000,
        });
        yield* service.send("+15559990001", "sign-in");
        return yield* Effect.result(service.send("+15559990001", "sign-in"));
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("ResendTooSoonError");
      assert(result.failure._tag === "ResendTooSoonError");
      expect(Duration.toMillis(result.failure.retryAfter)).toBeGreaterThan(0);
      expect(Duration.toMillis(result.failure.retryAfter)).toBeLessThanOrEqual(60_000);
      // The original OTP is preserved — no replacement was issued.
      expect(sentOtps).toHaveLength(1);
      expect(MutableHashMap.has(records, "+15559990001:sign-in")).toBe(true);
    }),
  );

  it.effect("allows a resend after the cooldown window has elapsed", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      // Seed a record whose createdAt is older than the 60 s cooldown.
      MutableHashMap.set(records, "+15559990002:sign-in", {
        phoneNumber: "+15559990002",
        otpHash: testPepper("000000"),
        purpose: "sign-in",
        attempts: 0,
        createdAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 70_000 }),
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 5 * 60 * 1000 }),
      });

      yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({
          sendOtp: recordingSend,
          resendCooldown: 60_000,
        });
        yield* service.send("+15559990002", "sign-in");
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));

      // A fresh OTP was issued after the cooldown elapsed.
      expect(sentOtps).toHaveLength(1);
      expect(MutableHashMap.has(records, "+15559990002:sign-in")).toBe(true);
      // The new record has a fresh hash, not the seeded one.
      expect(
        Option.getOrUndefined(MutableHashMap.get(records, "+15559990002:sign-in"))?.otpHash,
      ).toBe(testPepper(recorded(sentOtps).otp));
    }),
  );

  it.effect("applies a 60 s cooldown by default, and none with resendCooldown: 0", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const { defaulted, disabled } = yield* Effect.gen(function* () {
        const defaultService = yield* PhoneOtp.make({ sendOtp: recordingSend });
        const disabledService = yield* PhoneOtp.make({ sendOtp: recordingSend, resendCooldown: 0 });

        return {
          defaulted: yield* sendTwice(defaultService.send("+15559990003", "sign-in")),
          disabled: yield* sendTwice(disabledService.send("+15559990004", "sign-in")),
        };
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));
      expect(Result.isSuccess(defaulted[0])).toBe(true);
      const refused = defaulted[1];
      assert(
        Result.isFailure(refused) && Predicate.isTagged(refused.failure, "ResendTooSoonError"),
      );
      expect(Duration.toMillis(refused.failure.retryAfter)).toBeGreaterThan(0);
      expect(Duration.toMillis(refused.failure.retryAfter)).toBeLessThanOrEqual(60_000);
      expect(disabled.every(Result.isSuccess)).toBe(true);
      expect(sentOtps.map((sent) => sent.phoneNumber)).toEqual([
        "+15559990003",
        "+15559990004",
        "+15559990004",
      ]);
    }),
  );

  // With sign-up disabled, an unknown number must hit the cooldown exactly
  // as a known one does, or the second request's answer reveals the account.
  it.effect(
    "answers a known and an unknown number alike within the cooldown when sign-up is disabled",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        seedPhoneUser("+15559990010", true);

        const { known, unknown } = yield* Effect.gen(function* () {
          const service = yield* PhoneOtp.make({
            disableSignUp: true,
            resendCooldown: 60_000,
            sendOtp: recordingSend,
          });

          const twice = (phoneNumber: string) =>
            Effect.all(
              [
                Effect.result(service.send(phoneNumber, "sign-in")),
                Effect.result(service.send(phoneNumber, "sign-in")),
              ],
              { concurrency: 1 },
            );
          return { known: yield* twice("+15559990010"), unknown: yield* twice("+15559990011") };
        }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));

        expect(unknown.map(observable)).toEqual(known.map(observable));
        expect(known.map(observable)).toEqual([
          { _tag: "Success" },
          {
            _tag: "Failure",
            error: "ResendTooSoonError",
            message: "Please wait before requesting another OTP",
          },
        ]);
        Array.forEach([known[1], unknown[1]], (result) => {
          expect(result._tag).toBe("Failure");
          assert(Result.isFailure(result));
          assert(Predicate.isTagged(result.failure, "ResendTooSoonError"));
          expect(Duration.toMillis(result.failure.retryAfter)).toBeGreaterThan(0);
          expect(Duration.toMillis(result.failure.retryAfter)).toBeLessThanOrEqual(60_000);
        });
        // Only the account holder is sent a code; the unknown number holds an
        // undelivered record as its cooldown marker.
        expect(sentOtps.map((sent) => sent.phoneNumber)).toEqual(["+15559990010"]);
        expect(MutableHashMap.has(records, "+15559990011:sign-in")).toBe(true);
        expect(MutableHashMap.size(users)).toBe(1);
      }),
  );

  // An unknown number's cooldown marker must never be redeemable. With
  // `zeroCrypto` the only code `send` can draw is all zeros, so a marker that
  // held an `otpLength`-digit code would match that guess.
  it.effect("stores a cooldown marker for an unknown number that no code redeems", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      seedPhoneUser("+15559990020", true);
      const otpLength = 6;
      const guess = "0".repeat(otpLength);

      yield* Effect.gen(function* () {
        const service = yield* PhoneOtp.make({
          otpLength,
          disableSignUp: true,
          resendCooldown: 60_000,
          sendOtp: recordingSend,
        }).pipe(Effect.provideService(SecureRandom.SecureRandom, zeroCrypto));
        yield* service.send("+15559990020", "sign-in");
        yield* service.send("+15559990021", "sign-in");
        const marker = Option.getOrUndefined(
          MutableHashMap.get(records, key("+15559990021", "sign-in")),
        );
        const error = yield* Effect.flip(service.signIn("+15559990021", guess));

        // The stub draws only the all-zero code, as the account holder's shows.
        expect(sentOtps).toEqual([{ phoneNumber: "+15559990020", otp: guess, purpose: "sign-in" }]);
        expect(marker).toBeDefined();
        expect(marker?.otpHash).not.toBe(testPepper(guess));
        expect(error).toMatchObject({ _tag: "PhoneOtpError", message: "Invalid or expired OTP" });
        expect(MutableHashMap.size(users)).toBe(1);
        expect(createdWith).toEqual([]);
      }).pipe(Effect.provide(testContext), Effect.provide(TestHooks));
    }),
  );
});

const recordStateOf = (record: {
  readonly attempts: number;
  readonly expiresAt: DateTime.Utc;
  readonly createdAt: DateTime.Utc;
}): RecordState => ({
  attempts: record.attempts,
  lifetime: DateTime.toEpochMillis(record.expiresAt) - DateTime.toEpochMillis(record.createdAt),
});

const recordOf = (phoneNumber: string) => (): Option.Option<RecordState> =>
  Option.map(MutableHashMap.get(records, key(phoneNumber, "sign-in")), recordStateOf);

const runPromise = <A, E>(
  program: Effect.Effect<
    A,
    E,
    | PhoneOtpStore
    | PhoneOtpUserStore
    | IdentifierStore
    | UserStore
    | SessionService
    | Hooks
    | RateLimitStore
    | TestCryptoServices
  >,
) =>
  makeTestContext().then((context) =>
    Effect.runPromise(program.pipe(Effect.provide(context), Effect.provide(TestHooks))),
  );

const failureAnswer = (message: string) => ({ _tag: "Failure", error: "PhoneOtpError", message });

// With sign-up disabled, `send` hides whether the number has an account,
// so verification must answer a number that holds an outstanding code exactly
// as it answers one that holds a marker record or nothing at all: through
// wrong codes, the attempt limit and expiry.
describe("PhoneOtpService verification where send hides the account", () => {
  const maxAttempts = 3;
  const expiresIn = 5 * 60 * 1000;
  const member = "+15559990100";
  const invalid = { _tag: "Failure", error: "PhoneOtpError", message: "Invalid or expired OTP" };

  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(records);
    MutableHashMap.clear(otpFailures);
    MutableHashMap.clear(sessions);
    sentOtps.length = 0;
    storeOps.length = 0;
    seq = 0;
    createdWith.length = 0;
    seedPhoneUser(member, true);
    vi.useFakeTimers({ toFake: ["Date"] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  /** Run `sequence` for `phoneNumber`, requesting a code first when `send` is set. */
  const run = (
    disableSignUp: boolean,
    sequence: (typeof verifySequences)[number],
    phoneNumber: string,
    send: boolean,
  ) =>
    Effect.gen(function* () {
      const service = yield* PhoneOtp.make({
        maxAttempts,
        expiresIn,
        disableSignUp,
        sendOtp: recordingSend,
      });
      return yield* runVerifySequence(sequence, {
        maxAttempts,
        expiresIn,
        ...(send && { send: service.send(phoneNumber, "sign-in") }),
        verify: service.signIn(phoneNumber, wrongCode),
        record: recordOf(phoneNumber),
      });
    });

  it.each(verifySequences)("answers %s alike for every number", async (sequence) => {
    const { known, unknown, unrequested } = await runPromise(
      Effect.gen(function* () {
        return {
          known: yield* run(true, sequence, member, true),
          unknown: yield* run(true, sequence, "+15559990101", true),
          unrequested: yield* run(true, sequence, "+15559990102", false),
        };
      }),
    );

    // The unknown number's marker record is counted and expired exactly as
    // the account holder's code record, and every answer matches.
    expect(unknown).toEqual(known);
    const lifetime = expiresIn;
    expect(known.map((step) => step.record)).toEqual(
      sequence === "wrong codes"
        ? [
            Option.some({ attempts: 0, lifetime }),
            Option.some({ attempts: 1, lifetime }),
            Option.some({ attempts: 2, lifetime }),
            Option.none(),
            Option.none(),
          ]
        : [Option.some({ attempts: 0, lifetime }), Option.none(), Option.none()],
    );
    // A number holding no record at all answers the same.
    expect(unrequested.map((step) => step.answer)).toEqual(known.map((step) => step.answer));
    expect(known.slice(1).map((step) => step.answer)).toEqual(known.slice(1).map(() => invalid));
    expect(sentOtps.map((sent) => sent.phoneNumber)).toEqual([member]);
  });

  it.effect("keeps the expiry and attempt-limit answers where sign-up is enabled", () =>
    Effect.gen(function* () {
      const { wrong, expired } = yield* Effect.promise(() =>
        runPromise(
          Effect.gen(function* () {
            return {
              wrong: yield* run(false, "wrong codes", member, true),
              expired: yield* run(false, "expired code", member, true),
            };
          }),
        ),
      );
      expect(wrong.slice(1).map((step) => step.answer)).toEqual([
        invalid,
        invalid,
        failureAnswer("Too many attempts"),
        invalid,
      ]);
      expect(expired.slice(1).map((step) => step.answer)).toEqual([
        failureAnswer("OTP has expired"),
        invalid,
      ]);
    }),
  );

  it.effect("does the same store work to send to a known and an unknown number", () =>
    Effect.gen(function* () {
      const { knownOps, unknownOps } = yield* Effect.promise(() =>
        runPromise(
          Effect.gen(function* () {
            const service = yield* PhoneOtp.make({ disableSignUp: true, sendOtp: recordingSend });
            yield* service.send(member, "sign-in");
            const knownAddressOps = storeOps.splice(0);
            yield* service.send("+15559990101", "sign-in");

            return { knownOps: knownAddressOps, unknownOps: storeOps.splice(0) };
          }),
        ),
      );

      expect(unknownOps).toEqual(knownOps);
      expect(knownOps).toEqual(["get", "upsert"]);
      expect(recordOf("+15559990101")()).toEqual(recordOf(member)());
    }),
  );

  it.effect("answers a known number whose record has used every attempt generically", () =>
    Effect.gen(function* () {
      // The defensive branch: a record that reached `maxAttempts` without being
      // deleted. The correct code must answer the generic message as well.
      const { answer, record } = yield* Effect.promise(() =>
        runPromise(
          Effect.gen(function* () {
            const service = yield* PhoneOtp.make({
              maxAttempts,
              expiresIn,
              disableSignUp: true,
              sendOtp: recordingSend,
            });
            yield* service.send(member, "sign-in");
            const stored = Option.getOrUndefined(
              MutableHashMap.get(records, key(member, "sign-in")),
            );
            assert(stored !== undefined, "send stored the OTP record");

            MutableHashMap.set(records, key(member, "sign-in"), {
              ...stored,
              attempts: maxAttempts,
            });
            return {
              answer: observable(
                yield* Effect.result(service.signIn(member, recorded(sentOtps).otp)),
              ),
              record: recordOf(member)(),
            };
          }),
        ),
      );

      expect(answer).toEqual(invalid);
      expect(record).toEqual(Option.none());
    }),
  );

  it.effect("keeps the specific expiry and attempt-limit messages for phone-verification", () =>
    Effect.gen(function* () {
      const created = seedPhoneUser("+15559990200", false);
      const phone = "+15559990200";
      const recordState = (): Option.Option<RecordState> =>
        Option.map(MutableHashMap.get(records, key(phone, "phone-verification")), recordStateOf);

      const runSequence = (sequence: (typeof verifySequences)[number]) =>
        Effect.gen(function* () {
          const service = yield* PhoneOtp.make({
            maxAttempts,
            expiresIn,
            disableSignUp: true,
            sendOtp: recordingSend,
          });
          return yield* runVerifySequence(sequence, {
            maxAttempts,
            expiresIn,
            send: service.send(phone, "phone-verification"),
            verify: service.verifyPhoneNumber(created.id, phone, wrongCode),
            record: recordState,
          });
        });

      const { wrong, expired } = yield* Effect.promise(() =>
        runPromise(
          Effect.gen(function* () {
            return {
              wrong: yield* runSequence("wrong codes"),
              expired: yield* runSequence("expired code"),
            };
          }),
        ),
      );
      expect(wrong.slice(1).map((step) => step.answer)).toEqual([
        failureAnswer("Invalid or expired OTP"),
        failureAnswer("Invalid or expired OTP"),
        failureAnswer("Too many attempts"),
        failureAnswer("Invalid or expired OTP"),
      ]);
      expect(expired.slice(1).map((step) => step.answer)).toEqual([
        failureAnswer("OTP has expired"),
        failureAnswer("Invalid or expired OTP"),
      ]);
    }),
  );
});

// As for email OTPs, the wrong codes a number accepts are bounded across
// resends by a count per number + purpose that a resend never resets.
const runInContext = <A, E>(
  program: Effect.Effect<
    A,
    E,
    | PhoneOtpStore
    | PhoneOtpUserStore
    | IdentifierStore
    | UserStore
    | SessionService
    | RateLimitStore
    | TestCryptoServices
    | Hooks
  >,
) =>
  makeTestContext().then((context) =>
    Effect.runPromise(program.pipe(Effect.provide(context), Effect.provide(TestHooks))),
  );

/** The repeated-send attack against `phoneNumber` for a day, with the default policy. */
/** Run `effect` and answer with `"ok"` or the tag it failed with. */
const outcomeOf = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.match(effect, { onSuccess: () => "ok", onFailure: (error) => error._tag });

/**
 * Three rounds against `phoneNumber`, with no time passing: request a code,
 * then guess three wrong codes. The per-recipient cap is off, so the run
 * shows what wrong codes alone do.
 */
const attackNumber = (phoneNumber: string, disableSignUp = false) =>
  Effect.gen(function* () {
    const service = yield* PhoneOtp.make({
      disableSignUp,
      sendOtp: recordingSend,
      recipientSendLimit: false,
    });
    return yield* Effect.forEach(
      [1, 2, 3],
      () =>
        Effect.gen(function* () {
          const sent = yield* outcomeOf(service.send(phoneNumber, "sign-in"));
          const guesses = yield* Effect.forEach(
            [1, 2, 3],
            () => outcomeOf(service.signIn(phoneNumber, wrongCode)),
            { concurrency: 1 },
          );

          return { sent, guesses };
        }),
      { concurrency: 1 },
    );
  });

/** What {@link attackNumber} gets under the default `Hooks` base: five guesses, then none. */
const throttledAttack = [
  { sent: "ok", guesses: ["PhoneOtpError", "PhoneOtpError", "PhoneOtpError"] },
  { sent: "ok", guesses: ["PhoneOtpError", "PhoneOtpError", "RateLimitError"] },
  // The last guess was refused uncompared, so its code is still out and the
  // resend cooldown holds the next one: a minute at most.
  { sent: "ResendTooSoonError", guesses: ["RateLimitError", "RateLimitError", "RateLimitError"] },
];

describe("PhoneOtpService wrong codes across resends", () => {
  const member = "+15559990200";

  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(records);
    MutableHashMap.clear(otpFailures);
    MutableHashMap.clear(sessions);
    sentOtps.length = 0;
    storeOps.length = 0;
    seq = 0;
    createdWith.length = 0;
    seedPhoneUser(member, true);
    vi.useFakeTimers({ toFake: ["Date"] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it.effect(
    "never holds the owner's next code back, and draws every guess from the number's bucket",
    () =>
      Effect.gen(function* () {
        expect(yield* Effect.promise(() => runInContext(attackNumber(member)))).toEqual(
          throttledAttack,
        );
        expect(sentOtps).toHaveLength(2);
      }),
  );

  it.effect("answers a known and an unknown number alike when sign-up is disabled", () =>
    Effect.gen(function* () {
      const { known, unknown } = yield* Effect.promise(() =>
        runInContext(
          Effect.gen(function* () {
            // Each number has its own bucket, so the second run starts afresh.
            return {
              known: yield* attackNumber(member, true),
              unknown: yield* attackNumber("+15559990201", true),
            };
          }),
        ),
      );

      expect(unknown).toEqual(known);
      expect(known).toEqual(throttledAttack);
      expect(sentOtps.every((sent) => sent.phoneNumber === member)).toBe(true);
    }),
  );

  it.effect(
    "never locks the owner out: a minute after the bucket ran dry, the right code signs in",
    () =>
      Effect.gen(function* () {
        const user = yield* Effect.promise(() =>
          runInContext(
            Effect.gen(function* () {
              yield* attackNumber(member);
              const service = yield* PhoneOtp.make({
                sendOtp: recordingSend,
                recipientSendLimit: false,
              });
              yield* advanceTime(60_000);
              yield* service.send(member, "sign-in");
              const signedIn = yield* service.signIn(member, recorded(sentOtps, 2).otp);

              return signedIn.user.id;
            }),
          ),
        );

        expect(user).toBe("user-1");
      }),
  );
});
