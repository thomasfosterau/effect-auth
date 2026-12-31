import { assert, describe, expect, beforeEach, afterEach, vi } from "vite-plus/test";
import { it } from "@effect/vitest";
import { type RateLimitEntry, RateLimitStore } from "../RateLimit.ts";
import { EmailPasswordStore, exemptFromSecondFactor } from "./EmailPassword.ts";
import { enrolledGate, testChallenge } from "../testing/SecondFactor.ts";
import { expectFailTagResult } from "../testing/ResultAssertions.ts";
import {
  memoryApiKeyStore,
  memoryEmailPasswordStore,
  memoryRateLimitStore,
} from "../testing/MemoryStores.ts";
import { ApiKeyStore } from "../ApiKey.ts";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as TestClock from "effect/testing/TestClock";
import * as Tracer from "effect/Tracer";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import { SecureRandom } from "effect/crypto";
import { Hooks, makePlugin, type SendCodeAttempt } from "../Hooks.ts";
import { testCryptoContext, type TestCryptoServices, testPepper } from "../testing/TestCrypto.ts";
import {
  type EmailOtpCreateUserInput,
  type EmailOtpPurpose,
  type EmailOtpRecord,
  EmailOtpStore,
  EmailOtpUserStore,
} from "./EmailOtp.ts";
import * as EmailOtp from "./EmailOtp.ts";
import {
  type Identifier,
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
} from "../Identifier.ts";
import { make, SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { UserStore } from "../UserStore.ts";
import type { OtpFailures, Session, User, SessionConfig } from "../Types.ts";
import * as Errors from "../Errors.ts";
import {
  observable,
  advanceTime,
  sendTwice,
  type RecordState,
  recordingOtpFailures,
  runVerifySequence,
  verifySequences,
  wrongCode,
  zeroCrypto,
} from "../testing/Passwordless.ts";
import { inlineDeliveryScheduler } from "../testing/Delivery.ts";
import { authenticateGate } from "../testing/AuthenticateGate.ts";
import type { AuthenticateAttempt } from "../Hooks.ts";
import { memorySessionStore } from "../testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "../SessionStore.ts";
import { definedKeys } from "../DefinedKeys.ts";
import { atTestEpoch } from "../testing/TestEpoch.ts";

/** The no-op hooks, with the detached sends run in place so a test reads them on return. */
const TestHooks = Layer.merge(Hooks.Default, inlineDeliveryScheduler);

// The `index`th item a test double recorded; a missing one fails the test.
const recorded = <A>(items: ReadonlyArray<A>, index = 0): A => {
  const item = items[index];
  assert(item !== undefined, `expected a recorded item at index ${index}`);
  return item;
};

const users = MutableHashMap.empty<string, User>();
const identifierRecords = MutableHashMap.empty<string, Identifier>();
const otpRecords = MutableHashMap.empty<string, EmailOtpRecord>();
/** Each email + purpose pair's failure budget. */
const otpFailures = MutableHashMap.empty<string, OtpFailures>();
const sessions = MutableHashMap.empty<string, Session>();
const sentOtps: Array<{ email: string; otp: string; purpose: EmailOtpPurpose }> = [];
/** The name of each `EmailOtpStore` call, in order. */
const storeOps: string[] = [];

const identifierStore = memoryIdentifierStore(identifierRecords);

const recordKey = (email: string, purpose: EmailOtpPurpose) => `${email}:${purpose}`;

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
        if (session.userId === userId) {
          MutableHashMap.remove(sessions, id);
        }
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

const addUser = (user: User) => {
  MutableHashMap.set(users, user.id, user);
};

/** Seed an email identifier the way the store would persist it. */
const addEmailIdentifier = (userId: string, email: string, verified: boolean) => {
  const identifier = makeIdentifier({
    userId,
    type: "email",
    value: email,
    verified,
    ...definedKeys({ verifiedAt: verified ? DateTime.nowUnsafe() : undefined }),
    now: DateTime.nowUnsafe(),
  });
  MutableHashMap.set(identifierRecords, identifier.id, identifier);
};

const findEmailIdentifier = (email: string): Option.Option<Identifier> =>
  Array.findFirst(
    globalThis.Array.from(MutableHashMap.values(identifierRecords)),
    (identifier) => identifier.type === "email" && identifier.value === email,
  );

const emailOtpUserStore = {
  createUser: (input: EmailOtpCreateUserInput) =>
    Effect.gen(function* () {
      createdWith.push(input.identifier);
      const now = yield* DateTime.now;

      const user: User = {
        id: `user-${MutableHashMap.size(users) + 1}`,
        ...(input.name !== undefined && { name: input.name }),
        createdAt: now,
        updatedAt: now,
        attributes: {},
      };
      addUser(user);
      return { user, created: true };
    }),
};

/** The `identifier` each `createUser` call was given. */
const createdWith: Array<EmailOtpCreateUserInput["identifier"]> = [];

const emailOtpStore = {
  upsert: (record: EmailOtpRecord) =>
    Effect.sync(() => {
      storeOps.push("upsert");
      MutableHashMap.set(otpRecords, recordKey(record.email, record.purpose), record);
      return record;
    }),

  get: (email: string, purpose: EmailOtpPurpose) =>
    Effect.sync(() => {
      storeOps.push("get");
      return MutableHashMap.get(otpRecords, recordKey(email, purpose));
    }),

  delete: (email: string, purpose: EmailOtpPurpose) =>
    Effect.sync(() => {
      storeOps.push("delete");
      MutableHashMap.remove(otpRecords, recordKey(email, purpose));
    }),

  consume: (email: string, purpose: EmailOtpPurpose) =>
    Effect.sync(() => {
      storeOps.push("consume");
      const found = MutableHashMap.get(otpRecords, recordKey(email, purpose));
      MutableHashMap.remove(otpRecords, recordKey(email, purpose));
      return found;
    }),

  incrementAttempts: (email: string, purpose: EmailOtpPurpose) =>
    Effect.gen(function* () {
      storeOps.push("incrementAttempts");
      const record = Option.getOrUndefined(
        MutableHashMap.get(otpRecords, recordKey(email, purpose)),
      );
      if (!record) {
        return yield* new Errors.AuthError({
          message: "OTP record not found",
        });
      }

      const updated = { ...record, attempts: record.attempts + 1 };
      MutableHashMap.set(otpRecords, recordKey(email, purpose), updated);
      return Option.some(updated.attempts);
    }),

  ...recordingOtpFailures<EmailOtpPurpose>(otpFailures, storeOps),
};

const sessionConfig: SessionConfig = {
  sessionExpiresIn: {
    activePeriod: 1000 * 60 * 60 * 24,
    idlePeriod: 1000 * 60 * 60 * 12,
  },
};

/** Password hashes, so a test can see a first proof clear one. */
const passwordHashes = MutableHashMap.empty<string, string>();
const emailPasswordStore = memoryEmailPasswordStore({
  users: MutableHashMap.empty(),
  passwordHashes,
});

const makeTestContext = async (
  rateLimits: MutableHashMap.MutableHashMap<string, RateLimitEntry> = MutableHashMap.empty(),
) => {
  // SessionService's `make` now resolves SessionStore | UserStore | Hooks at
  // construction time, so Hooks must be provided alongside the raw stores.
  const sessionManager = await Effect.runPromise(
    Effect.provide(
      make(sessionConfig),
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
        Context.make(EmailPasswordStore, emailPasswordStore),
      ),
      Context.merge(
        Context.merge(
          Context.make(EmailOtpStore, emailOtpStore),
          Context.make(EmailOtpUserStore, emailOtpUserStore),
        ),
        Context.merge(
          Context.merge(
            Context.make(IdentifierStore, identifierStore),
            Context.make(UserStore, userStore),
          ),
          testCryptoContext(),
        ),
      ),
    ),
    RateLimitStore,
    memoryRateLimitStore(rateLimits),
  );
};

const recordingSend = (email: string, otp: string, purpose: EmailOtpPurpose) =>
  Effect.sync(() => {
    sentOtps.push({ email, otp, purpose });
  });

/** Run `body` against a fresh email OTP service with `config`. */
const runOtp = <A, E>(
  body: (service: typeof EmailOtp.EmailOtpService.Service) => Effect.Effect<A, E>,
  config: Partial<EmailOtp.EmailOtpConfig> = {},
) =>
  makeTestContext().then((context) =>
    Effect.runPromise(
      Effect.provide(
        Effect.flatMap(EmailOtp.make({ sendVerificationOtp: recordingSend, ...config }), body),
        context,
      ).pipe(Effect.provide(TestHooks)),
    ),
  );

describe("EmailOtpService", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(otpRecords);
    MutableHashMap.clear(otpFailures);
    MutableHashMap.clear(sessions);
    MutableHashMap.clear(passwordHashes);
    sentOtps.splice(0, sentOtps.length);
    storeOps.length = 0;
    createdWith.length = 0;
  });

  describe("code shape and requester binding", () => {
    it.effect("draws 8 base32 characters for sign-in and reset, 8 digits for verification", () =>
      Effect.gen(function* () {
        addUser({
          id: "known",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        });
        addEmailIdentifier("known", "known@example.com", true);
        yield* Effect.promise(() =>
          runOtp((service) =>
            Effect.all(
              [
                service.send("a@example.com", "sign-in"),
                service.send("known@example.com", "forget-password"),
                service.send("c@example.com", "email-verification"),
              ],
              { concurrency: 1 },
            ),
          ),
        );
        expect(sentOtps.map((sent) => sent.otp)).toEqual([
          expect.stringMatching(/^[A-HJ-NP-Z2-9]{8}$/),
          expect.stringMatching(/^[A-HJ-NP-Z2-9]{8}$/),
          expect.stringMatching(/^\d{8}$/),
        ]);
      }),
    );

    it.effect("redeems a code typed in lower case with a hyphen", () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runOtp((service) =>
            Effect.gen(function* () {
              yield* service.send("typed@example.com", "sign-in");
              const otp = recorded(sentOtps).otp.toLowerCase();
              return yield* service.check(
                "typed@example.com",
                `${otp.slice(0, 4)}-${otp.slice(4)}`,
                "sign-in",
              );
            }),
          ),
        );
        expect(result.verified).toBe(true);
      }),
    );

    it.effect("answers no attempt id unless binding is on", () =>
      Effect.gen(function* () {
        const sent = yield* Effect.promise(() =>
          runOtp((service) => service.send("unbound@example.com", "sign-in")),
        );
        expect(Option.isNone(sent.attemptId)).toBe(true);
      }),
    );

    it.effect("redeems a bound code only beside its attempt id", () =>
      Effect.gen(function* () {
        const outcome = yield* Effect.promise(() =>
          runOtp(
            (service) =>
              Effect.gen(function* () {
                const sent = yield* service.send("bound@example.com", "sign-in");
                assert(Option.isSome(sent.attemptId), "a bound code answers its attempt id");
                const otp = recorded(sentOtps).otp;
                const bare = yield* Effect.result(
                  service.check("bound@example.com", otp, "sign-in"),
                );
                const other = yield* Effect.result(
                  service.check("bound@example.com", otp, "sign-in", { attemptId: "another" }),
                );
                const beside = yield* service.check("bound@example.com", otp, "sign-in", {
                  attemptId: sent.attemptId.value,
                });

                return { bare, other, beside };
              }),
            { requesterBinding: true },
          ),
        );
        expectFailTagResult(outcome.bare, "EmailOtpError");
        expectFailTagResult(outcome.other, "EmailOtpError");
        expect(outcome.beside.verified).toBe(true);
      }),
    );

    it.effect("answers an attempt id for an address with no account, as for one with", () =>
      Effect.gen(function* () {
        addUser({
          id: "known",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        });
        addEmailIdentifier("known", "known@example.com", true);
        const [known, unknown] = yield* Effect.promise(() =>
          runOtp(
            (service) =>
              Effect.all(
                [
                  service.send("known@example.com", "forget-password"),
                  service.send("nobody@example.com", "forget-password"),
                ],
                { concurrency: 1 },
              ),
            { requesterBinding: true },
          ),
        );
        expect(Option.isSome(known.attemptId)).toBe(true);
        expect(Option.isSome(unknown.attemptId)).toBe(true);
        expect(sentOtps.map((sent) => sent.email)).toEqual(["known@example.com"]);
      }),
    );

    it.effect("does not bind an email-verification code", () =>
      Effect.gen(function* () {
        const sent = yield* Effect.promise(() =>
          runOtp((service) => service.send("verify@example.com", "email-verification"), {
            requesterBinding: true,
          }),
        );
        expect(Option.isNone(sent.attemptId)).toBe(true);
      }),
    );
  });

  it.effect("should send a sign-in code and store only its hash", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("new@example.com", "sign-in");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentOtps.length).toBe(1);
      const sent = recorded(sentOtps);
      expect(sent.email).toBe("new@example.com");
      expect(sent.purpose).toBe("sign-in");
      expect(sent.otp).toMatch(/^[A-HJ-NP-Z2-9]{8}$/);

      const record = Option.getOrUndefined(
        MutableHashMap.get(otpRecords, "new@example.com:sign-in"),
      );
      expect(record).toBeDefined();
      expect(record?.otpHash).toBe(testPepper(sent.otp));
      expect(record?.otpHash).not.toBe(sent.otp);
      expect(record?.attempts).toBe(0);
    }),
  );

  it.effect("should respect a custom OTP length and replace outstanding codes", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({
            otpLength: 10,
            resendCooldown: 0,
            sendVerificationOtp: recordingSend,
          });
          yield* service.send("repeat@example.com", "sign-in");
          yield* service.send("repeat@example.com", "sign-in");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentOtps.length).toBe(2);
      expect(sentOtps[0]?.otp).toMatch(/^[A-HJ-NP-Z2-9]{10}$/);
      // One active OTP per email + purpose: only the latest hash remains.
      expect(MutableHashMap.size(otpRecords)).toBe(1);
      expect(
        Option.getOrUndefined(MutableHashMap.get(otpRecords, "repeat@example.com:sign-in"))
          ?.otpHash,
      ).toBe(testPepper(recorded(sentOtps, 1).otp));
    }),
  );

  it.effect(
    "should sign in a new user with a valid OTP, creating a verified email identifier and session",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
            yield* service.send("  Fresh@Example.COM ", "sign-in");
            return yield* service.signIn("fresh@example.com", recorded(sentOtps).otp, {
              sessionAttributes: { device: "test" },
            });
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks));

        // The OTP proves email ownership, so the new user's email identifier is
        // created verified.
        expect(findEmailIdentifier("fresh@example.com")).toEqual(
          Option.some(expect.objectContaining({ userId: result.user.id, verified: true })),
        );
        // The store was handed the address to create the user with.
        expect(createdWith).toEqual([
          {
            type: "email",
            value: "fresh@example.com",
            verified: true,
            verifiedAt: expect.objectContaining({ _tag: "Utc" }),
          },
        ]);
        expect(result.session?.userId).toBe(result.user.id);
        expect(result.session?.attributes).toEqual({
          device: "test",
          authenticationMethods: ["email-otp"],
        });
        expect(MutableHashMap.size(sessions)).toBe(1);
        // One-time use: record consumed.
        expect(MutableHashMap.size(otpRecords)).toBe(0);
      }),
  );

  it.effect("should sign in an existing user without creating a new one", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      addUser({
        id: "user-known",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-known", "known@example.com", true);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("known@example.com", "sign-in");
          return yield* service.signIn("known@example.com", recorded(sentOtps).otp);
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result.user.id).toBe("user-known");
      expect(MutableHashMap.size(users)).toBe(1);
      expect(result.session?.userId).toBe("user-known");
    }),
  );

  it.effect(
    "answers a second-factor challenge, and no session, for a user the gate requires one of",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        addUser({
          id: "user-enrolled",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        });
        addEmailIdentifier("user-enrolled", "enrolled@example.com", true);
        const challenged: Array<string> = [];
        const signIn = Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("enrolled@example.com", "sign-in");
          return yield* service.signIn("enrolled@example.com", recorded(sentOtps).otp);
        }).pipe(Effect.provide(testContext));

        const gated = yield* signIn.pipe(
          Effect.provide(Layer.merge(TestHooks, enrolledGate(challenged))),
        );
        expect(gated.secondFactor).toEqual(testChallenge);
        expect(gated.session).toBeUndefined();
        expect(challenged).toEqual(["user-enrolled"]);

        sentOtps.length = 0;
        const exempt = yield* signIn.pipe(
          Effect.provide(
            Layer.mergeAll(
              TestHooks,
              enrolledGate(challenged),
              exemptFromSecondFactor("email-otp"),
            ),
          ),
        );
        expect(exempt.secondFactor).toBeUndefined();
        expect(exempt.session?.userId).toBe("user-enrolled");
        expect(challenged).toEqual(["user-enrolled"]);
      }),
  );

  it.effect("runs beforeAuthenticate with the resolved user before the code is checked", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      addUser({
        id: "user-gated",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-gated", "gated@example.com", true);
      const seen: Array<AuthenticateAttempt> = [];

      const refused = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("gated@example.com", "sign-in");
          return yield* Effect.flip(service.signIn("gated@example.com", recorded(sentOtps).otp));
        }),
        testContext,
      ).pipe(Effect.provide(authenticateGate(seen, true)));

      expect(refused).toBeInstanceOf(Errors.RateLimitError);
      expect(seen).toEqual([
        {
          method: "email-otp",
          identifier: { type: "email", value: "gated@example.com" },
          userId: "user-gated",
        },
      ]);
      // Refused before the code was checked: the code is neither spent nor counted.
      const record = Option.getOrUndefined(
        MutableHashMap.get(otpRecords, recordKey("gated@example.com", "sign-in")),
      );
      expect(record?.attempts).toBe(0);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.each(["forget-password", "email-verification"] as const)(
    "check runs beforeAuthenticate for %s before the code is checked",
    async (purpose) => {
      const testContext = await makeTestContext();
      addUser({
        id: "user-checked",
        createdAt: DateTime.nowUnsafe(),
        updatedAt: DateTime.nowUnsafe(),
        attributes: {},
      });
      addEmailIdentifier("user-checked", "checked@example.com", true);
      const seen: Array<AuthenticateAttempt> = [];

      const refused = await Effect.runPromise(
        Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
            yield* service.send("checked@example.com", purpose);
            return yield* Effect.flip(
              service.check("checked@example.com", recorded(sentOtps).otp, purpose),
            );
          }),
          testContext,
        ).pipe(Effect.provide(authenticateGate(seen, true))),
      );

      expect(refused).toBeInstanceOf(Errors.RateLimitError);
      expect(seen).toEqual([
        {
          method: "email-otp",
          identifier: { type: "email", value: "checked@example.com" },
          userId: "user-checked",
        },
      ]);
      // Refused before the code was checked: it is neither spent nor counted.
      const record = Option.getOrUndefined(
        MutableHashMap.get(otpRecords, recordKey("checked@example.com", purpose)),
      );
      expect(record?.attempts).toBe(0);
    },
  );

  it.effect("check keys an address with no account on the address alone", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const seen: Array<AuthenticateAttempt> = [];

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* Effect.flip(service.check("nobody@example.com", "123456", "forget-password"));
        }),
        testContext,
      ).pipe(Effect.provide(authenticateGate(seen, false)));

      expect(seen).toEqual([
        {
          method: "email-otp",
          identifier: { type: "email", value: "nobody@example.com" },
          userId: undefined,
        },
      ]);
    }),
  );

  it.effect("send runs beforeSendCode with the captcha token before anything is stored", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const attempts: Array<SendCodeAttempt> = [];
      const refusing = makePlugin({
        beforeSendCode: (attempt) =>
          Effect.suspend(() => {
            attempts.push(attempt);
            return Effect.fail(new Errors.CaptchaError({ message: "no" }));
          }),
      }).pipe(Layer.provide(Hooks.Default), Layer.merge(inlineDeliveryScheduler));

      const refused = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          return yield* Effect.flip(
            service.send(" Sent@Example.com ", "sign-in", { captchaToken: "tok" }),
          );
        }),
        testContext,
      ).pipe(Effect.provide(refusing));

      expect(refused).toBeInstanceOf(Errors.CaptchaError);
      expect(attempts).toEqual([
        {
          method: "email-otp",
          purpose: "sign-in",
          address: "sent@example.com",
          captchaToken: "tok",
        },
      ]);
      expect(MutableHashMap.size(otpRecords)).toBe(0);
      expect(sentOtps).toEqual([]);
    }),
  );

  it.effect(
    "counts no failure against the email when beforeAuthenticate refuses a wrong code",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const seen: Array<AuthenticateAttempt> = [];

        yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
            yield* service.send("gated@example.com", "sign-in");
            yield* Effect.flip(service.signIn("gated@example.com", wrongCode));
          }),
          testContext,
        ).pipe(Effect.provide(authenticateGate(seen, true)));

        // The hook refused before the code was checked: no attempt, no failure budget.
        expect(seen).toHaveLength(1);
        expect(
          Option.getOrUndefined(
            MutableHashMap.get(otpRecords, recordKey("gated@example.com", "sign-in")),
          )?.attempts,
        ).toBe(0);
        expect(MutableHashMap.size(otpFailures)).toBe(0);
      }),
  );

  it.effect(
    "clears a squatter's password, sessions and credentials on the address's first proof",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        // A squatter signed up with the address and a password they know, and
        // holds a session; the address was never verified.
        addUser({
          id: "user-squat",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        });
        addEmailIdentifier("user-squat", "victim@example.com", false);
        MutableHashMap.set(passwordHashes, "user-squat", "squatter-hash");
        const now = yield* DateTime.now;
        MutableHashMap.set(sessions, "squatter-session", {
          id: "squatter-session",
          userId: "user-squat",
          expiresAt: DateTime.makeUnsafe(DateTime.toEpochMillis(now) + 3_600_000),
          createdAt: now,
          lastActivityAt: now,
          attributes: {},
        });

        // The squatter also minted an API key, which the first proof removes.
        const apiKeys = memoryApiKeyStore();
        yield* apiKeys.create({
          id: "squatter-key",
          start: "abcdef",
          keyHash: "squatter-key-hash",
          userId: "user-squat",
          enabled: true,
          metadata: {},
          createdAt: DateTime.makeUnsafe(0),
          updatedAt: DateTime.makeUnsafe(0),
        });

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
            yield* service.send("victim@example.com", "sign-in");
            return yield* service.signIn("victim@example.com", recorded(sentOtps).otp);
          }).pipe(Effect.provideService(ApiKeyStore, apiKeys)),
          testContext,
        ).pipe(Effect.provide(TestHooks));

        // The holder of the address is signed in; the squatter's password and
        // session are gone, so only the session just issued remains.
        expect(result.user.id).toBe("user-squat");
        expect(MutableHashMap.has(passwordHashes, "user-squat")).toBe(false);
        expect(MutableHashMap.has(sessions, "squatter-session")).toBe(false);
        expect(
          Array.fromIterable(MutableHashMap.values(sessions)).map((session) => session.userId),
        ).toEqual(["user-squat"]);
        expect(yield* apiKeys.listByUserId("user-squat")).toEqual([]);
        expect(
          Option.map(findEmailIdentifier("victim@example.com"), (found) => found.verified),
        ).toEqual(Option.some(true));
      }),
  );

  it.effect("keeps the password and sessions of an account whose address is already verified", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      addUser({
        id: "user-owner",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-owner", "victim@example.com", true);
      MutableHashMap.set(passwordHashes, "user-owner", "owner-hash");

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("victim@example.com", "sign-in");
          return yield* service.signIn("victim@example.com", recorded(sentOtps).otp);
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(Option.getOrUndefined(MutableHashMap.get(passwordHashes, "user-owner"))).toBe(
        "owner-hash",
      );
    }),
  );

  it.effect("should reject a replayed OTP (one-time use)", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("once@example.com", "sign-in");
          const otp = recorded(sentOtps).otp;
          yield* service.signIn("once@example.com", otp);
          return yield* Effect.result(service.signIn("once@example.com", otp));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("EmailOtpError");
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );

  it.effect("accepts one of concurrent submissions of the right code", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      // Reads that yield, as a database round trip does: every request reads
      // the code before any of them spends it.
      const slowStore: typeof EmailOtpStore.Service = {
        ...emailOtpStore,
        get: (email, purpose) =>
          Effect.tap(emailOtpStore.get(email, purpose), () => Effect.yieldNow),
      };

      const outcomes = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({
            sendVerificationOtp: recordingSend,
            maxAttempts: 5,
          }).pipe(Effect.provideService(EmailOtpStore, slowStore));
          yield* service.send("race@example.com", "email-verification");
          const otp = recorded(sentOtps).otp;
          return yield* Effect.forEach(
            [otp, otp, otp],
            (code) => Effect.result(service.check("race@example.com", code, "email-verification")),
            { concurrency: "unbounded" },
          );
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(outcomes.filter(Result.isSuccess)).toHaveLength(1);
      expect(MutableHashMap.size(otpRecords)).toBe(0);
    }),
  );

  it.effect("accepts an OTP at expiry and rejects it 1 ms later", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      const expiresAt = DateTime.makeUnsafe(yield* Clock.currentTimeMillis);
      const createdAt = DateTime.subtract(expiresAt, { milliseconds: 60 * 1000 });
      const record = (email: string): EmailOtpRecord => ({
        email,
        otpHash: testPepper("123456"),
        purpose: "sign-in",
        attempts: 0,
        createdAt,
        expiresAt,
      });
      MutableHashMap.set(otpRecords, "edge@example.com:sign-in", record("edge@example.com"));
      MutableHashMap.set(otpRecords, "late@example.com:sign-in", record("late@example.com"));

      const { atExpiry, expired } = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          const atExpiryResult = yield* service.signIn("edge@example.com", "123456");
          yield* TestClock.adjust("1 millis");
          const expiredResult = yield* Effect.result(service.signIn("late@example.com", "123456"));

          return { atExpiry: atExpiryResult, expired: expiredResult };
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(atExpiry.user.id).toBeDefined();
      expect(expired._tag).toBe("Failure");
      assert(Result.isFailure(expired));
      expect(expired.failure._tag).toBe("EmailOtpError");
      expect(expired.failure.message).toBe("OTP has expired");
      expect(MutableHashMap.size(otpRecords)).toBe(0);
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );

  it.effect(
    "should increment attempts on a wrong OTP and delete the record when the limit is hit",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailOtp.make({
              maxAttempts: 3,
              sendVerificationOtp: recordingSend,
            });
            yield* service.send("guess@example.com", "sign-in");

            const first = yield* Effect.result(service.signIn("guess@example.com", "000000"));
            const second = yield* Effect.result(service.signIn("guess@example.com", "000001"));
            const third = yield* Effect.result(service.signIn("guess@example.com", "000002"));
            // Record has been deleted; even the real OTP no longer works.
            const real = yield* Effect.result(
              service.signIn("guess@example.com", recorded(sentOtps).otp),
            );

            expect(first._tag).toBe("Failure");
            expect(second._tag).toBe("Failure");
            expect(third._tag).toBe("Failure");
            expect(real._tag).toBe("Failure");
            assert(Result.isFailure(real));
            expect(real.failure._tag).toBe("EmailOtpError");
            expect(MutableHashMap.size(otpRecords)).toBe(0);
            expect(MutableHashMap.size(sessions)).toBe(0);
            expect(MutableHashMap.size(users)).toBe(0);
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks));
      }),
  );

  it.effect("should allow the correct OTP after fewer than maxAttempts failures", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("fumble@example.com", "sign-in");
          yield* Effect.result(service.signIn("fumble@example.com", "000000"));
          return yield* service.signIn("fumble@example.com", recorded(sentOtps).otp);
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(
        Option.map(findEmailIdentifier("fumble@example.com"), (found) => found.userId),
      ).toEqual(Option.some(result.user.id));
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );

  it.effect(
    "should not send sign-in OTPs to unknown emails when sign-up is disabled, storing a marker",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        // Anti-enumeration: succeeds without sending, and stores an undelivered
        // marker record as it would a code.
        yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailOtp.make({
              disableSignUp: true,
              sendVerificationOtp: recordingSend,
            });
            yield* service.send("stranger@example.com", "sign-in");
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks));

        expect(sentOtps.length).toBe(0);
        expect(
          Option.getOrUndefined(MutableHashMap.get(otpRecords, "stranger@example.com:sign-in"))
            ?.attempts,
        ).toBe(0);
      }),
  );

  it.effect("should not create users at sign-in when sign-up is disabled", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      MutableHashMap.set(otpRecords, "orphan@example.com:sign-in", {
        email: "orphan@example.com",
        otpHash: testPepper("123456"),
        purpose: "sign-in",
        attempts: 0,
        createdAt: yield* DateTime.now,
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 60 * 1000 }),
      });

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({
            disableSignUp: true,
            sendVerificationOtp: recordingSend,
          });
          return yield* Effect.result(service.signIn("orphan@example.com", "123456"));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("EmailOtpError");
      expect(MutableHashMap.size(users)).toBe(0);
      expect(MutableHashMap.size(identifierRecords)).toBe(0);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect("should only send forget-password OTPs to existing users, succeeding either way", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      addUser({
        id: "user-member",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-member", "member@example.com", true);

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("missing@example.com", "forget-password");
          yield* service.send("member@example.com", "forget-password");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      // Anti-enumeration: both calls succeed, only the existing user gets a code,
      // and the missing email holds an undelivered marker record.
      expect(sentOtps.length).toBe(1);
      expect(sentOtps[0]?.email).toBe("member@example.com");
      expect(sentOtps[0]?.purpose).toBe("forget-password");
      expect(MutableHashMap.size(otpRecords)).toBe(2);
      expect(MutableHashMap.has(otpRecords, "missing@example.com:forget-password")).toBe(true);
    }),
  );

  it.effect("should verify email-verification OTPs via check without creating a session", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("verify@example.com", "email-verification");
          return yield* service.check(
            "verify@example.com",
            recorded(sentOtps).otp,
            "email-verification",
          );
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result).toEqual({ email: "verify@example.com", verified: true });
      expect(MutableHashMap.size(sessions)).toBe(0);
      // One-time use: record consumed.
      expect(MutableHashMap.size(otpRecords)).toBe(0);
    }),
  );

  it.effect("should scope OTPs to their purpose", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          yield* service.send("scoped@example.com", "email-verification");
          // A code issued for email-verification must not sign the user in.
          return yield* Effect.result(service.signIn("scoped@example.com", recorded(sentOtps).otp));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("EmailOtpError");
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect("should fail with ResendTooSoonError when a resend is within the cooldown window", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({
            sendVerificationOtp: recordingSend,
            resendCooldown: 60_000,
          });
          yield* service.send("user@example.com", "sign-in");
          return yield* Effect.result(service.send("user@example.com", "sign-in"));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("ResendTooSoonError");
      assert(result.failure._tag === "ResendTooSoonError");
      expect(Duration.toMillis(result.failure.retryAfter)).toBeGreaterThan(0);
      expect(Duration.toMillis(result.failure.retryAfter)).toBeLessThanOrEqual(60_000);
      // The original OTP is preserved — no replacement was issued.
      expect(sentOtps.length).toBe(1);
      expect(MutableHashMap.size(otpRecords)).toBe(1);
    }),
  );

  it.effect("should allow a resend after the cooldown window has elapsed", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      // Seed an OTP record whose createdAt is older than the 60 s cooldown.
      MutableHashMap.set(otpRecords, "user@example.com:sign-in", {
        email: "user@example.com",
        otpHash: testPepper("123456"),
        purpose: "sign-in",
        attempts: 0,
        createdAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 70_000 }),
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 5 * 60 * 1000 }),
      });

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({
            sendVerificationOtp: recordingSend,
            resendCooldown: 60_000,
          });
          yield* service.send("user@example.com", "sign-in");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      // A fresh OTP was issued after the cooldown elapsed.
      expect(sentOtps.length).toBe(1);
      expect(MutableHashMap.size(otpRecords)).toBe(1);
      // The new record has a fresh hash, not the seeded one.
      expect(
        Option.getOrUndefined(MutableHashMap.get(otpRecords, "user@example.com:sign-in"))?.otpHash,
      ).toBe(testPepper(recorded(sentOtps).otp));
    }),
  );

  it.effect("should scope the cooldown to each purpose independently", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({
            sendVerificationOtp: recordingSend,
            resendCooldown: 60_000,
          });
          // First send for sign-in; immediate re-send for a different purpose is allowed.
          yield* service.send("user@example.com", "sign-in");
          yield* service.send("user@example.com", "email-verification");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentOtps.length).toBe(2);
      expect(MutableHashMap.size(otpRecords)).toBe(2);
    }),
  );

  it.effect("should apply a 60 s cooldown by default, and none with resendCooldown: 0", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const { defaulted, disabled } = yield* Effect.provide(
        Effect.gen(function* () {
          const defaultService = yield* EmailOtp.make({ sendVerificationOtp: recordingSend });
          const disabledService = yield* EmailOtp.make({
            sendVerificationOtp: recordingSend,
            resendCooldown: 0,
          });

          return {
            defaulted: yield* sendTwice(defaultService.send("default@example.com", "sign-in")),
            disabled: yield* sendTwice(disabledService.send("repeat@example.com", "sign-in")),
          };
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(Result.isSuccess(defaulted[0])).toBe(true);
      const refused = defaulted[1];
      assert(
        Result.isFailure(refused) && Predicate.isTagged(refused.failure, "ResendTooSoonError"),
      );
      expect(Duration.toMillis(refused.failure.retryAfter)).toBeGreaterThan(0);
      expect(Duration.toMillis(refused.failure.retryAfter)).toBeLessThanOrEqual(60_000);
      expect(disabled.every(Result.isSuccess)).toBe(true);
      expect(sentOtps.map((sent) => sent.email)).toEqual([
        "default@example.com",
        "repeat@example.com",
        "repeat@example.com",
      ]);
    }),
  );

  // Where `send` hides whether the email has an account, an unknown email
  // must hit the cooldown exactly as a known one does, or the second request's
  // answer reveals the account.
  it.each([
    { purpose: "sign-in", disableSignUp: true },
    { purpose: "forget-password", disableSignUp: false },
  ] as const)(
    "answers a known and an unknown email alike within the cooldown ($purpose, disableSignUp: $disableSignUp)",
    async ({ purpose, disableSignUp }) => {
      const testContext = await makeTestContext();
      addUser({
        id: "user-member",
        createdAt: DateTime.nowUnsafe(),
        updatedAt: DateTime.nowUnsafe(),
        attributes: {},
      });
      addEmailIdentifier("user-member", "member@example.com", true);

      const { known, unknown } = await Effect.runPromise(
        Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailOtp.make({
              disableSignUp,
              resendCooldown: 60_000,
              sendVerificationOtp: recordingSend,
            });

            const twice = (email: string) =>
              Effect.all(
                [
                  Effect.result(service.send(email, purpose)),
                  Effect.result(service.send(email, purpose)),
                ],
                { concurrency: 1 },
              );
            return {
              known: yield* twice("member@example.com"),
              unknown: yield* twice("missing@example.com"),
            };
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks)),
      );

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
      // Only the account holder is sent a code; the unknown email holds an
      // undelivered record as its cooldown marker.
      expect(sentOtps.map((sent) => sent.email)).toEqual(["member@example.com"]);
      expect(MutableHashMap.has(otpRecords, `missing@example.com:${purpose}`)).toBe(true);
    },
  );

  // An unknown email's cooldown marker must never be redeemable. With
  // `zeroCrypto` the only code `send` can draw is all zeros, so a marker that
  // held an `otpLength`-digit code would match that guess.
  it.each([
    { purpose: "sign-in", disableSignUp: true },
    { purpose: "forget-password", disableSignUp: false },
  ] as const)(
    "stores a cooldown marker for an unknown email that no code redeems ($purpose)",
    async ({ purpose, disableSignUp }) => {
      const testContext = await makeTestContext();
      addUser({
        id: "user-member",
        createdAt: DateTime.nowUnsafe(),
        updatedAt: DateTime.nowUnsafe(),
        attributes: {},
      });
      addEmailIdentifier("user-member", "member@example.com", true);
      const otpLength = 6;
      const guess = "0".repeat(otpLength);

      await Effect.runPromise(
        Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailOtp.make({
              otpLength,
              alphabet: "digits",
              disableSignUp,
              resendCooldown: 60_000,
              sendVerificationOtp: recordingSend,
            }).pipe(Effect.provideService(SecureRandom.SecureRandom, zeroCrypto));
            yield* service.send("member@example.com", purpose);
            yield* service.send("missing@example.com", purpose);
            const marker = Option.getOrUndefined(
              MutableHashMap.get(otpRecords, recordKey("missing@example.com", purpose)),
            );
            const error = yield* Effect.flip(
              purpose === "sign-in"
                ? Effect.asVoid(service.signIn("missing@example.com", guess))
                : Effect.asVoid(service.check("missing@example.com", guess, purpose)),
            );

            // The stub draws only the all-zero code, as the account holder's shows.
            expect(sentOtps).toEqual([{ email: "member@example.com", otp: guess, purpose }]);
            expect(marker).toBeDefined();
            expect(marker?.otpHash).not.toBe(testPepper(guess));
            expect(error).toMatchObject({
              _tag: "EmailOtpError",
              message: "Invalid or expired OTP",
            });
            expect(MutableHashMap.size(users)).toBe(1);
            expect(createdWith).toEqual([]);
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks)),
      );
    },
  );
});

const recordOf = (email: string, purpose: EmailOtpPurpose) => (): Option.Option<RecordState> =>
  Option.map(MutableHashMap.get(otpRecords, recordKey(email, purpose)), (record) => ({
    attempts: record.attempts,
    lifetime: DateTime.toEpochMillis(record.expiresAt) - DateTime.toEpochMillis(record.createdAt),
  }));

const runPromise = <A, E>(
  program: Effect.Effect<
    A,
    E,
    | EmailOtpStore
    | EmailOtpUserStore
    | IdentifierStore
    | UserStore
    | SessionService
    | EmailPasswordStore
    | Hooks
    | RateLimitStore
    | TestCryptoServices
  >,
) =>
  makeTestContext().then((context) =>
    Effect.runPromise(Effect.provide(program, context).pipe(Effect.provide(TestHooks))),
  );

const failureAnswer = (message: string) => ({ _tag: "Failure", error: "EmailOtpError", message });

// Where `send` hides whether the email has an account, verification must
// answer an email that holds an outstanding code exactly as it answers one
// that holds a marker record or nothing at all: through wrong codes, the
// attempt limit and expiry.
describe("EmailOtpService verification where send hides the account", () => {
  const maxAttempts = 3;
  const expiresIn = 5 * 60 * 1000;
  const hidden = [
    { purpose: "sign-in", disableSignUp: true },
    { purpose: "forget-password", disableSignUp: false },
  ] as const;
  const invalid = { _tag: "Failure", error: "EmailOtpError", message: "Invalid or expired OTP" };

  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(otpRecords);
    MutableHashMap.clear(otpFailures);
    MutableHashMap.clear(sessions);
    sentOtps.splice(0, sentOtps.length);
    storeOps.length = 0;
    createdWith.length = 0;
    addUser({
      id: "user-member",
      createdAt: DateTime.nowUnsafe(),
      updatedAt: DateTime.nowUnsafe(),
      attributes: {},
    });
    addEmailIdentifier("user-member", "member@example.com", true);
    vi.useFakeTimers({ toFake: ["Date"] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  /** Run `sequence` for `email`, requesting a code first when `send` is set. */
  const run = (
    config: { readonly purpose: EmailOtpPurpose; readonly disableSignUp: boolean },
    sequence: (typeof verifySequences)[number],
    email: string,
    send: boolean,
  ) =>
    Effect.gen(function* () {
      const service = yield* EmailOtp.make({
        maxAttempts,
        expiresIn,
        disableSignUp: config.disableSignUp,
        sendVerificationOtp: recordingSend,
      });
      return yield* runVerifySequence(sequence, {
        maxAttempts,
        expiresIn,
        ...(send && { send: service.send(email, config.purpose) }),
        verify:
          config.purpose === "sign-in"
            ? service.signIn(email, wrongCode)
            : service.check(email, wrongCode, config.purpose),
        record: recordOf(email, config.purpose),
      });
    });

  it.each(
    hidden.flatMap((config) =>
      verifySequences.map((sequence) => Object.assign({}, config, { sequence })),
    ),
  )(
    "answers $sequence alike for every email ($purpose, disableSignUp: $disableSignUp)",
    async ({ purpose, disableSignUp, sequence }) => {
      const config = { purpose, disableSignUp };
      const { known, unknown, unrequested } = await runPromise(
        Effect.gen(function* () {
          return {
            known: yield* run(config, sequence, "member@example.com", true),
            unknown: yield* run(config, sequence, "missing@example.com", true),
            unrequested: yield* run(config, sequence, "absent@example.com", false),
          };
        }),
      );

      // The unknown email's marker record is counted and expired exactly as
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
      // An email holding no record at all answers the same.
      expect(unrequested.map((step) => step.answer)).toEqual(known.map((step) => step.answer));
      expect(known.slice(1).map((step) => step.answer)).toEqual(known.slice(1).map(() => invalid));
      expect(sentOtps.map((sent) => sent.email)).toEqual(["member@example.com"]);
    },
  );

  it.each([
    { purpose: "sign-in", disableSignUp: false },
    { purpose: "email-verification", disableSignUp: true },
  ] as const)(
    "keeps the expiry and attempt-limit answers where the account isn't hidden ($purpose, disableSignUp: $disableSignUp)",
    async ({ purpose, disableSignUp }) => {
      const config = { purpose, disableSignUp };
      const { wrong, expired } = await runPromise(
        Effect.gen(function* () {
          return {
            wrong: yield* run(config, "wrong codes", "member@example.com", true),
            expired: yield* run(config, "expired code", "member@example.com", true),
          };
        }),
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
    },
  );

  it.each(hidden)(
    "does the same store work to send to a known and an unknown email ($purpose)",
    async ({ purpose, disableSignUp }) => {
      const { knownOps, unknownOps } = await runPromise(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({
            disableSignUp,
            sendVerificationOtp: recordingSend,
          });
          yield* service.send("member@example.com", purpose);
          const knownAddressOps = storeOps.splice(0);
          yield* service.send("missing@example.com", purpose);

          return { knownOps: knownAddressOps, unknownOps: storeOps.splice(0) };
        }),
      );

      expect(unknownOps).toEqual(knownOps);
      expect(knownOps).toEqual(["get", "upsert"]);
      expect(recordOf("missing@example.com", purpose)()).toEqual(
        recordOf("member@example.com", purpose)(),
      );
    },
  );

  it.each(hidden)(
    "answers the generic message for a known email whose record has used every attempt ($purpose, disableSignUp: $disableSignUp)",
    async ({ purpose, disableSignUp }) => {
      // Seed the defensive branch: a record that reached `maxAttempts` without
      // being deleted. Even the correct code must answer the generic message.
      const { answer, record } = await runPromise(
        Effect.gen(function* () {
          const service = yield* EmailOtp.make({
            maxAttempts,
            expiresIn,
            disableSignUp,
            sendVerificationOtp: recordingSend,
          });
          yield* service.send("member@example.com", purpose);
          const stored = Option.getOrUndefined(
            MutableHashMap.get(otpRecords, recordKey("member@example.com", purpose)),
          );
          assert(stored !== undefined, "send stored the OTP record");

          MutableHashMap.set(otpRecords, recordKey("member@example.com", purpose), {
            ...stored,
            attempts: maxAttempts,
          });
          const otp = recorded(sentOtps).otp;
          const result =
            purpose === "sign-in"
              ? yield* Effect.result(service.signIn("member@example.com", otp))
              : yield* Effect.result(service.check("member@example.com", otp, purpose));

          return {
            answer: observable(result),
            record: recordOf("member@example.com", purpose)(),
          };
        }),
      );

      expect(answer).toEqual(invalid);
      expect(record).toEqual(Option.none());
    },
  );

  it.effect("records the real reason on the signIn span while answering the generic message", () =>
    Effect.gen(function* () {
      // The span keeps the reason operators need; the caller sees only the
      // generic message. Capture the spans the service creates.
      const spans: Tracer.NativeSpan[] = [];
      const tracer = Tracer.make({
        span(options) {
          const span = new Tracer.NativeSpan(options);
          spans.push(span);
          return span;
        },
      });

      const answers = yield* Effect.promise(() =>
        runPromise(
          Effect.gen(function* () {
            const service = yield* EmailOtp.make({
              maxAttempts,
              expiresIn,
              disableSignUp: true,
              sendVerificationOtp: recordingSend,
            });
            yield* service.send("member@example.com", "sign-in");
            // Wrong codes past the limit, then one more against the deleted record.
            return yield* Effect.replicateEffect(
              Effect.result(service.signIn("member@example.com", wrongCode)).pipe(
                Effect.map(observable),
              ),
              maxAttempts + 1,
              { concurrency: 1 },
            );
          }).pipe(Effect.provideService(Tracer.Tracer, tracer)),
        ),
      );

      expect(answers).toEqual(globalThis.Array.from({ length: maxAttempts + 1 }, () => invalid));
      const reasons = spans
        .filter((span) => span.name === "EmailOtpService.signIn")
        .map((span) => span.attributes.get("auth.otp.failure"));
      expect(reasons).toEqual(["mismatch", "mismatch", "attempts", "missing"]);
    }),
  );
});

// `maxAttempts` bounds one code, and a resend issues a new one, so the
// wrong codes an address accepts must be bounded across resends: a failure
// count per email + purpose that a resend never resets, delaying each send
// once it grows, and cleared only by a successful verification.
const runInContext = <A, E>(
  program: Effect.Effect<
    A,
    E,
    | EmailOtpStore
    | EmailOtpUserStore
    | IdentifierStore
    | UserStore
    | SessionService
    | EmailPasswordStore
    | RateLimitStore
    | TestCryptoServices
    | Hooks
  >,
) =>
  makeTestContext().then((context) =>
    Effect.runPromise(Effect.provide(program, context).pipe(Effect.provide(TestHooks))),
  );

/** Run `effect` and answer with `"ok"` or the tag it failed with. */
const outcomeOf = <A, E extends { readonly _tag: string }, R>(effect: Effect.Effect<A, E, R>) =>
  Effect.match(effect, { onSuccess: () => "ok", onFailure: (error) => error._tag });

/**
 * Three rounds against `email`, with no time passing: request a code, then
 * guess three wrong codes. The per-recipient cap is off, so the run shows
 * what wrong codes alone do.
 */
const attackEmail = (
  email: string,
  options: { readonly purpose?: EmailOtpPurpose; readonly disableSignUp?: boolean } = {},
) =>
  Effect.gen(function* () {
    const purpose = options.purpose ?? "sign-in";
    const service = yield* EmailOtp.make({
      disableSignUp: options.disableSignUp ?? false,
      sendVerificationOtp: recordingSend,
      recipientSendLimit: false,
    });
    const guess: Effect.Effect<unknown, { readonly _tag: string }> =
      purpose === "sign-in"
        ? service.signIn(email, wrongCode)
        : service.check(email, wrongCode, purpose);
    return yield* Effect.forEach(
      [1, 2, 3],
      () =>
        Effect.gen(function* () {
          const sent = yield* outcomeOf(service.send(email, purpose));
          const guesses = yield* Effect.forEach([1, 2, 3], () => outcomeOf(guess), {
            concurrency: 1,
          });

          return { sent, guesses };
        }),
      { concurrency: 1 },
    );
  });

/** What {@link attackEmail} gets under the default `Hooks` base: five guesses, then none. */
const throttledAttack = [
  { sent: "ok", guesses: ["EmailOtpError", "EmailOtpError", "EmailOtpError"] },
  { sent: "ok", guesses: ["EmailOtpError", "EmailOtpError", "RateLimitError"] },
  // The last guess was refused uncompared, so its code is still out and the
  // resend cooldown holds the next one: a minute at most.
  { sent: "ResendTooSoonError", guesses: ["RateLimitError", "RateLimitError", "RateLimitError"] },
];

describe("EmailOtpService wrong codes across resends", () => {
  const member = "member@example.com";

  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(otpRecords);
    MutableHashMap.clear(otpFailures);
    MutableHashMap.clear(sessions);
    sentOtps.splice(0, sentOtps.length);
    storeOps.length = 0;
    createdWith.length = 0;
    addUser({
      id: "user-member",
      createdAt: DateTime.nowUnsafe(),
      updatedAt: DateTime.nowUnsafe(),
      attributes: {},
    });
    addEmailIdentifier("user-member", member, true);
    vi.useFakeTimers({ toFake: ["Date"] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it.effect(
    "never holds the owner's next code back, and draws every guess from the email's bucket",
    () =>
      Effect.gen(function* () {
        expect(yield* Effect.promise(() => runInContext(attackEmail(member)))).toEqual(
          throttledAttack,
        );
        expect(sentOtps).toHaveLength(2);
      }),
  );

  it.each([
    { purpose: "sign-in", disableSignUp: true },
    { purpose: "forget-password", disableSignUp: false },
  ] as const)(
    "answers a known and an unknown email alike ($purpose, disableSignUp: $disableSignUp)",
    async ({ purpose, disableSignUp }) => {
      const { known, unknown } = await runInContext(
        Effect.gen(function* () {
          // Each address has its own bucket, so the second run starts afresh.
          return {
            known: yield* attackEmail(member, { purpose, disableSignUp }),
            unknown: yield* attackEmail("missing@example.com", { purpose, disableSignUp }),
          };
        }),
      );

      expect(unknown).toEqual(known);
      expect(known).toEqual(throttledAttack);
      expect(sentOtps.every((sent) => sent.email === member)).toBe(true);
    },
  );

  it.effect(
    "never locks the owner out: a minute after the bucket ran dry, the right code signs in",
    () =>
      Effect.gen(function* () {
        const user = yield* Effect.promise(() =>
          runInContext(
            Effect.gen(function* () {
              yield* attackEmail(member);
              const service = yield* EmailOtp.make({
                sendVerificationOtp: recordingSend,
                recipientSendLimit: false,
              });
              yield* advanceTime(60_000);
              yield* service.send(member, "sign-in");
              const signedIn = yield* service.signIn(member, recorded(sentOtps, 2).otp);

              return signedIn.user.id;
            }),
          ),
        );

        expect(user).toBe("user-member");
      }),
  );
});
