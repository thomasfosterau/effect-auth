import { sha256Hex } from "../testing/Sha256.ts";
import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Clock from "effect/Clock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as TestClock from "effect/testing/TestClock";
import * as Exit from "effect/Exit";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Redacted from "effect/Redacted";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { type AuthenticateAttempt, Hooks } from "../Hooks.ts";
import { authenticateGate } from "../testing/AuthenticateGate.ts";
import { expectFailTag, expectFailTagResult } from "../testing/ResultAssertions.ts";
import { testCryptoContext, testPepper } from "../testing/TestCrypto.ts";
import { testRootSecret } from "../testing/RootSecret.ts";
import { RootSecret, sealerFor } from "../RootSecret.ts";
import { SessionService, make as makeSessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { memorySsoSessionStore, type SsoSession, SsoSessionStore } from "../SsoSession.ts";
import { AuthError } from "../Errors.ts";
import { UserStore } from "../UserStore.ts";
import {
  type PendingMultiFactor,
  type MultiFactorRecord,
  MultiFactorStore,
  PendingMultiFactorStore,
} from "./MultiFactor.ts";
import * as MultiFactor from "./MultiFactor.ts";
import { memoryAccountManagementStore, memoryMultiFactorStore } from "../testing/MemoryStores.ts";
import { AccountManagementStore } from "../AccountManagementStore.ts";
import * as Cipher from "../Cipher.ts";
import { type CreateUserInput, EmailPasswordStore } from "../email/EmailPassword.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "../Identifier.ts";
import { generateHotp, generateTotp } from "./Otp.ts";
import { PasswordHasher } from "../password/Password.ts";
import * as Password from "../password/Password.ts";
import { scryptHasher } from "../password/Scrypt.ts";
import type { Session, User, SessionConfig } from "../Types.ts";
import { memorySessionStore } from "../testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "../SessionStore.ts";
import { TrustedDeviceStore } from "../TrustedDevice.ts";
import { atTestEpoch } from "../testing/TestEpoch.ts";

const users = MutableHashMap.empty<string, User>();
const identifiers = MutableHashMap.empty<string, Identifier>();
const passwordHashes = MutableHashMap.empty<string, string>();
const multiFactorRecords = MutableHashMap.empty<string, MultiFactorRecord>();
/** The sealed TOTP secret stored for `userId`. */
const storedSecret = (userId: string) =>
  Option.getOrUndefined(MutableHashMap.get(multiFactorRecords, userId))?.secret;
const pendingChallenges = MutableHashMap.empty<string, PendingMultiFactor>();
const pendingAttempts = MutableHashMap.empty<string, number>();
const sessions = MutableHashMap.empty<string, Session>();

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

const emailPasswordStore = {
  createUser: (input: CreateUserInput) =>
    Effect.sync(() => {
      const user: User = {
        id: `user-${MutableHashMap.size(users) + 1}`,
        ...(input.name !== undefined && { name: input.name }),
        createdAt: DateTime.nowUnsafe(),
        updatedAt: DateTime.nowUnsafe(),
        attributes: input.attributes ?? {},
      };
      MutableHashMap.set(users, user.id, user);
      return { user, created: true };
    }),

  getPasswordHash: (userId: string) =>
    Effect.sync(() => MutableHashMap.get(passwordHashes, userId)),

  clearPasswordHash: (userId: string) =>
    Effect.sync(() => void MutableHashMap.remove(passwordHashes, userId)),
  setPasswordHash: (userId: string, hash: string) =>
    Effect.sync(() => {
      MutableHashMap.set(passwordHashes, userId, hash);
    }),
};

// Every read yields the fiber, as a database round trip would, so concurrent
// redemptions interleave between a read and the write that follows.
const memoryMultiFactor = memoryMultiFactorStore(multiFactorRecords);
const multiFactorStore: typeof MultiFactorStore.Service = {
  ...memoryMultiFactor,
  get: (userId) => Effect.tap(memoryMultiFactor.get(userId), () => Effect.yieldNow),
};

const pendingMultiFactorStore = {
  create: (pending: PendingMultiFactor) =>
    Effect.sync(() => {
      MutableHashMap.set(pendingChallenges, pending.token, pending);
      return pending;
    }),

  get: (token: string) =>
    Effect.sync(() => MutableHashMap.get(pendingChallenges, token)).pipe(
      Effect.tap(() => Effect.yieldNow),
    ),

  consume: (token: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(pendingAttempts, token);
      const found = Option.getOrNull(MutableHashMap.get(pendingChallenges, token));
      MutableHashMap.remove(pendingChallenges, token);
      return Option.fromNullishOr(found);
    }),

  recordFailedAttempt: (token: string) =>
    Effect.sync(() => {
      const attempts = Option.getOrElse(MutableHashMap.get(pendingAttempts, token), () => 0) + 1;
      MutableHashMap.set(pendingAttempts, token, attempts);
      return attempts;
    }),

  delete: (token: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(pendingChallenges, token);
      MutableHashMap.remove(pendingAttempts, token);
    }),

  deleteByUserId: (userId: string) =>
    Effect.sync(() => {
      MutableHashMap.forEach(pendingChallenges, (pending, token) => {
        if (pending.userId !== userId) return;
        MutableHashMap.remove(pendingChallenges, token);
        MutableHashMap.remove(pendingAttempts, token);
      });
    }),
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
      makeSessionService(sessionConfig),
      Context.merge(
        Context.merge(Context.make(SessionStore, sessionStore), Context.make(UserStore, userStore)),
        testCryptoContext(),
      ),
    ).pipe(Effect.provide(Hooks.Default)),
  );

  return Context.merge(
    Context.make(SessionService, sessionManager),
    Context.merge(
      Context.make(SessionStore, sessionStore),
      Context.merge(
        Context.make(UserStore, userStore),
        Context.merge(
          Context.merge(
            Context.make(EmailPasswordStore, emailPasswordStore),
            Context.make(IdentifierStore, memoryIdentifierStore(identifiers)),
          ),
          Context.merge(
            Context.make(MultiFactorStore, multiFactorStore),
            Context.merge(
              Context.merge(
                Context.make(PendingMultiFactorStore, pendingMultiFactorStore),
                Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
              ),
              testCryptoContext(),
            ),
          ),
        ),
      ),
    ),
  );
};

const seedUser = async (id: string, email: string, password: string): Promise<User> => {
  const user: User = {
    id,
    createdAt: DateTime.nowUnsafe(),
    updatedAt: DateTime.nowUnsafe(),
    attributes: {},
  };
  MutableHashMap.set(users, id, user);
  const identifier = makeIdentifier({
    userId: id,
    type: "email",
    value: email,
    verified: true,
    verifiedAt: DateTime.nowUnsafe(),
    now: DateTime.nowUnsafe(),
  });
  MutableHashMap.set(identifiers, identifier.id, identifier);

  const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
  const hashed = await Effect.runPromise(hasher.hash(password));
  MutableHashMap.set(passwordHashes, id, hashed.hash);

  return user;
};

const race = async <A, E, RedeemError>(
  userId: string,
  redeem: (
    service: Effect.Success<ReturnType<typeof MultiFactor.make>>,
    enabled: { readonly secret: string; readonly backupCodes: ReadonlyArray<string> },
  ) => Effect.Effect<ReadonlyArray<Effect.Effect<A, E>>, RedeemError>,
) => {
  const testContext = await makeTestContext();
  await seedUser(userId, `${userId}@example.com`, "correct-password");
  return Effect.runPromise(
    Effect.provide(
      Effect.gen(function* () {
        const service = yield* MultiFactor.make({
          issuer: "TestApp",
          skipVerificationOnEnable: true,
        });
        const enabled = yield* service.enable(userId, "correct-password");
        const attempts = yield* redeem(service, enabled);
        return yield* Effect.forEach(attempts, (attempt) => Effect.result(attempt), {
          concurrency: "unbounded",
        });
      }),
      testContext,
    ).pipe(Effect.provide(Hooks.Default)),
  );
};

type Links = typeof SsoSessionStore.Service;

/** The link an SSO sign-in left for the challenge `token`. */
const linked = (token: string, endedAt?: DateTime.Utc): SsoSession => ({
  id: `challenge:${sha256Hex(token)}`,
  providerId: "acme",
  userId: "user-sso",
  subject: "ada",
  sid: "_s1",
  createdAt: DateTime.makeUnsafe(0),
  expiresAt: DateTime.makeUnsafe("9999-01-01T00:00:00Z"),
  ...(endedAt !== undefined && { endedAt }),
});

describe("MultiFactorService", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifiers);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(multiFactorRecords);
    MutableHashMap.clear(pendingChallenges);
    MutableHashMap.clear(pendingAttempts);
    MutableHashMap.clear(sessions);
  });

  it.effect("should enable, confirm with a TOTP code, and report multi-factor as enabled", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() => seedUser("user-2fa-1", "totp@example.com", "correct-password"));

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({ issuer: "TestApp" });

          const enableResult = yield* service.enable("user-2fa-1", "correct-password");
          const enabledBeforeConfirm = yield* service.isEnabled("user-2fa-1");

          const code = yield* generateTotp(enableResult.secret);
          yield* service.confirmEnable("user-2fa-1", code);

          const enabledAfterConfirm = yield* service.isEnabled("user-2fa-1");

          expect(enableResult.secret.length).toBeGreaterThan(0);
          expect(enableResult.totpUri).toContain("otpauth://totp/");
          expect(enableResult.totpUri).toContain("TestApp");
          expect(enableResult.totpUri).toContain(encodeURIComponent("totp@example.com"));
          expect(enableResult.backupCodes).toHaveLength(10);
          Array.forEach(enableResult.backupCodes, (backupCode) => {
            expect(backupCode).toMatch(/^[0-9a-f]{5}-[0-9a-f]{5}$/);
          });

          // Backup codes are stored hashed, never in plaintext
          const record = Option.getOrUndefined(
            MutableHashMap.get(multiFactorRecords, "user-2fa-1"),
          );
          expect(record?.verified).toBe(true);
          Array.forEach(enableResult.backupCodes, (plaintext) => {
            expect(record?.backupCodes).not.toContain(plaintext);
          });
          // Each is peppered under the root secret, and the TOTP secret is sealed.
          expect(record?.backupCodes).toEqual(
            enableResult.backupCodes.map((backupCode) => testPepper(backupCode.replace("-", ""))),
          );
          expect(record?.secret.startsWith(Cipher.SEALED_PREFIX)).toBe(true);

          expect(enabledBeforeConfirm).toBe(false);
          expect(enabledAfterConfirm).toBe(true);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("should reject confirmEnable with an invalid code", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-2", "badcode@example.com", "correct-password"),
      );

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({ issuer: "TestApp" });
          yield* service.enable("user-2fa-2", "correct-password");
          return yield* Effect.result(service.confirmEnable("user-2fa-2", "000000"));
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("MultiFactorError");
      expect(
        Option.getOrUndefined(MutableHashMap.get(multiFactorRecords, "user-2fa-2"))?.verified,
      ).toBe(false);
    }),
  );

  it.effect("refuses to re-enrol a confirmed enrolment and keeps it in force", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-reenrol", "reenrol@example.com", "correct-password"),
      );

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({ issuer: "TestApp" });
          const first = yield* service.enable("user-2fa-reenrol", "correct-password");
          yield* service.confirmEnable("user-2fa-reenrol", yield* generateTotp(first.secret));
          const sealedBefore = Option.getOrUndefined(
            MutableHashMap.get(multiFactorRecords, "user-2fa-reenrol"),
          )?.secret;
          const result = yield* Effect.result(
            service.enable("user-2fa-reenrol", "correct-password"),
          );
          const enabledAfter = yield* service.isEnabled("user-2fa-reenrol");

          assert(Result.isFailure(result));
          expect(result.failure._tag).toBe("MultiFactorAlreadyEnabledError");
          expect(enabledAfter).toBe(true);
          const record = Option.getOrUndefined(
            MutableHashMap.get(multiFactorRecords, "user-2fa-reenrol"),
          );
          expect(record?.verified).toBe(true);
          expect(sealedBefore).toBeDefined();
          expect(record?.secret).toBe(sealedBefore);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("replaces an enrolment that was never confirmed", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-restart", "restart@example.com", "correct-password"),
      );

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({ issuer: "TestApp" });
          const first = yield* service.enable("user-2fa-restart", "correct-password");
          const firstSealed = Option.getOrUndefined(
            MutableHashMap.get(multiFactorRecords, "user-2fa-restart"),
          )?.secret;
          const second = yield* service.enable("user-2fa-restart", "correct-password");
          const stale = yield* Effect.result(
            service.confirmEnable("user-2fa-restart", yield* generateTotp(first.secret)),
          );
          yield* service.confirmEnable("user-2fa-restart", yield* generateTotp(second.secret));

          expect(second.secret).not.toBe(first.secret);
          const record = Option.getOrUndefined(
            MutableHashMap.get(multiFactorRecords, "user-2fa-restart"),
          );
          expectFailTagResult(stale, "MultiFactorError");
          expect(record?.verified).toBe(true);
          expect(record?.secret).toBeDefined();
          expect(record?.secret).not.toBe(firstSealed);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("should fail to enable with a wrong password", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-3", "wrongpw@example.com", "correct-password"),
      );

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({ issuer: "TestApp" });
          return yield* Effect.result(service.enable("user-2fa-3", "wrong-password"));
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("InvalidCredentialsError");
      expect(MutableHashMap.size(multiFactorRecords)).toBe(0);
    }),
  );

  it.effect("should fail to disable with a wrong password and remove the record on success", () =>
    Effect.gen(function* () {
      // Trusted devices are revoked by the successful disable only.
      const revokedDevices: string[] = [];
      const devices: typeof TrustedDeviceStore.Service = {
        upsert: (record) => Effect.succeed(record),
        getByTokenHash: () => Effect.succeedNone,
        delete: () => Effect.void,
        deleteByUserId: (userId) => Effect.sync(() => void revokedDevices.push(userId)),
      };
      // An email-change token minted while the factor guarded the account dies too.
      const revokedTokens: string[] = [];
      const testContext = Context.add(
        yield* Effect.promise(() => makeTestContext()),
        TrustedDeviceStore,
        devices,
      ).pipe(
        Context.add(AccountManagementStore, {
          ...memoryAccountManagementStore(),
          deleteByUserId: (userId) => Effect.sync(() => void revokedTokens.push(userId)),
        }),
      );
      yield* Effect.promise(() =>
        seedUser("user-2fa-4", "disable@example.com", "correct-password"),
      );

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
          });

          yield* service.enable("user-2fa-4", "correct-password");

          const wrongPassword = yield* Effect.result(
            service.disable("user-2fa-4", "wrong-password"),
          );
          const stillEnabled = yield* service.isEnabled("user-2fa-4");

          yield* service.disable("user-2fa-4", "correct-password");
          const enabledAfterDisable = yield* service.isEnabled("user-2fa-4");

          expect(wrongPassword._tag).toBe("Failure");
          assert(Result.isFailure(wrongPassword));
          expect(wrongPassword.failure._tag).toBe("InvalidCredentialsError");
          expect(stillEnabled).toBe(true);
          expect(enabledAfterDisable).toBe(false);
          expect(MutableHashMap.size(multiFactorRecords)).toBe(0);
          expect(revokedDevices).toEqual(["user-2fa-4"]);
          expect(revokedTokens).toEqual(["user-2fa-4"]);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("verifies a password hashed by a previous hasher through MultiAlgorithmVerifier", () =>
    Effect.gen(function* () {
      // Seeded with PBKDF2; the configured hasher is now scrypt.
      yield* Effect.promise(() =>
        seedUser("user-2fa-legacy", "legacy@example.com", "correct-password"),
      );
      const current = scryptHasher({ cost: 16384 });
      const testContext = Context.add(
        Context.add(yield* Effect.promise(() => makeTestContext()), PasswordHasher, current),
        Password.MultiAlgorithmVerifier,
        Password.multiAlgorithmVerifier([Password.pbkdf2Hasher({ iterations: 1000 }), current]),
      );

      const enabledAfterDisable = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
          });
          yield* service.enable("user-2fa-legacy", "correct-password");
          yield* service.regenerateBackupCodes("user-2fa-legacy", "correct-password");
          yield* service.disable("user-2fa-legacy", "correct-password");
          return yield* service.isEnabled("user-2fa-legacy");
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
      expect(enabledAfterDisable).toBe(false);
    }),
  );

  it.effect("should create a session on the challenge + verifyTotp happy path", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-5", "challenge@example.com", "correct-password"),
      );

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
          });

          const { secret } = yield* service.enable("user-2fa-5", "correct-password");
          const challenge = yield* service.beginChallenge("user-2fa-5");

          const code = yield* generateTotp(secret);
          return yield* service.verifyTotp(challenge.token, code, {
            sessionAttributes: { device: "test" },
          });
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result.userId).toBe("user-2fa-5");
      expect(result.session.userId).toBe("user-2fa-5");
      expect(result.session.attributes).toEqual({
        device: "test",
        authenticationMethods: ["totp"],
      });
      expect(MutableHashMap.size(sessions)).toBe(1);
      // Pending token is consumed on success
      expect(MutableHashMap.size(pendingChallenges)).toBe(0);
    }),
  );

  it.effect(
    "verifyTotpCode accepts a fresh code once and refuses a wrong code and its replay",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const testContext = yield* Effect.promise(() => makeTestContext());
        yield* Effect.promise(() =>
          seedUser("user-2fa-reauth", "reauth@example.com", "correct-password"),
        );

        const outcomes = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* MultiFactor.make({
              issuer: "TestApp",
              skipVerificationOnEnable: true,
            });
            const notEnrolled = yield* Effect.exit(
              service.verifyTotpCode("user-2fa-reauth", "000000"),
            );
            const { secret } = yield* service.enable("user-2fa-reauth", "correct-password");
            const code = yield* generateTotp(secret);
            const wrong = yield* Effect.exit(
              service.verifyTotpCode("user-2fa-reauth", code === "000000" ? "111111" : "000000"),
            );
            const first = yield* Effect.exit(service.verifyTotpCode("user-2fa-reauth", code));
            const replay = yield* Effect.exit(service.verifyTotpCode("user-2fa-reauth", code));

            return { notEnrolled, wrong, first, replay };
          }),
          testContext,
        ).pipe(Effect.provide(Hooks.Default));

        expectFailTag(outcomes.notEnrolled, "MultiFactorError");
        expectFailTag(outcomes.wrong, "MultiFactorError");
        expect(Exit.isSuccess(outcomes.first)).toBe(true);
        expectFailTag(outcomes.replay, "MultiFactorError");
        // A code spent re-authenticating never redeems a sign-in challenge either.
        expect(
          Option.getOrUndefined(MutableHashMap.get(multiFactorRecords, "user-2fa-reauth"))
            ?.lastUsedCounter,
        ).toBeDefined();
      }),
  );

  it.effect("should reject an expired pending token", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-6", "expired@example.com", "correct-password"),
      );

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
            pendingExpiresIn: 1,
          });

          const { secret } = yield* service.enable("user-2fa-6", "correct-password");
          const challenge = yield* service.beginChallenge("user-2fa-6");
          // Outlive the 1 ms lifetime.
          yield* TestClock.adjust("10 millis");

          const code = yield* generateTotp(secret);
          return yield* Effect.result(service.verifyTotp(challenge.token, code));
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("MultiFactorError");
      expect(MutableHashMap.size(sessions)).toBe(0);
      // Expired tokens are deleted eagerly
      expect(MutableHashMap.size(pendingChallenges)).toBe(0);
    }),
  );

  it.effect("should reject a replayed pending token", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() => seedUser("user-2fa-7", "replay@example.com", "correct-password"));

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
          });

          const { secret } = yield* service.enable("user-2fa-7", "correct-password");
          const challenge = yield* service.beginChallenge("user-2fa-7");

          const code = yield* generateTotp(secret);
          yield* service.verifyTotp(challenge.token, code);

          const replayCode = yield* generateTotp(secret);
          return yield* Effect.result(service.verifyTotp(challenge.token, replayCode));
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("MultiFactorError");
      // Only the first verification created a session
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );

  it.effect("should reject a replayed TOTP code on a fresh challenge", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-7b", "replay2@example.com", "correct-password"),
      );

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
          });

          const { secret } = yield* service.enable("user-2fa-7b", "correct-password");

          // First challenge: verify with code C1 → success
          const challenge1 = yield* service.beginChallenge("user-2fa-7b");
          const code = yield* generateTotp(secret);
          yield* service.verifyTotp(challenge1.token, code);

          // Second challenge: a fresh pending token, but same code C1 within window
          const challenge2 = yield* service.beginChallenge("user-2fa-7b");
          return yield* Effect.result(service.verifyTotp(challenge2.token, code));
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("MultiFactorError");
      // Only the first challenge produced a session
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );

  it.effect("caps wrong codes per challenge, and answers a capped challenge as a wrong code", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() => seedUser("user-2fa-cap", "cap@example.com", "correct-password"));

      const { wrong, rightAfterCap, pendingAfterFour } = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
          });
          const { secret } = yield* service.enable("user-2fa-cap", "correct-password");
          const challenge = yield* service.beginChallenge("user-2fa-cap");

          const wrongCode = () => Effect.flip(service.verifyTotp(challenge.token, "not-a-code"));
          const errors = [yield* wrongCode(), yield* wrongCode(), yield* wrongCode()];
          errors.push(yield* wrongCode());
          const pendingAfter4 = MutableHashMap.has(pendingChallenges, sha256Hex(challenge.token));
          // The fifth wrong code (the default cap) deletes the challenge.
          errors.push(yield* wrongCode());

          // From then on even the right code answers exactly as a wrong one.
          const code = yield* generateTotp(secret);
          const afterCap = yield* Effect.flip(service.verifyTotp(challenge.token, code));

          return { wrong: errors, rightAfterCap: afterCap, pendingAfterFour: pendingAfter4 };
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(pendingAfterFour).toBe(true);
      expect(wrong.map((error) => [error._tag, error.message])).toEqual(
        Array.replicate(["MultiFactorError", "Invalid multi-factor code"], 5),
      );
      expect([rightAfterCap._tag, rightAfterCap.message]).toEqual([
        "MultiFactorError",
        "Invalid multi-factor code",
      ]);
      expect(MutableHashMap.size(pendingChallenges)).toBe(0);
      expect(MutableHashMap.size(pendingAttempts)).toBe(0);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect("compares at most maxFailedAttempts of a concurrent burst of codes", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-burst", "burst@example.com", "correct-password"),
      );
      // Reads that yield, as a database round trip does: every code of the
      // burst reads the challenge before any of them is counted.
      const slowPending: typeof PendingMultiFactorStore.Service = {
        ...pendingMultiFactorStore,
        get: (token) => Effect.tap(pendingMultiFactorStore.get(token), () => Effect.yieldNow),
      };

      const outcomes = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
          }).pipe(Effect.provideService(PendingMultiFactorStore, slowPending));
          const { backupCodes } = yield* service.enable("user-2fa-burst", "correct-password");
          const challenge = yield* service.beginChallenge("user-2fa-burst");
          // Nine wrong codes, then a right one, past the default cap of 5.
          const codes = [...Array.replicate("wrong-backup", 9), backupCodes[0] ?? ""];
          return yield* Effect.forEach(
            codes,
            (code) => Effect.result(service.verifyBackupCode(challenge.token, code)),
            { concurrency: "unbounded" },
          );
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(outcomes.filter(Result.isSuccess)).toHaveLength(0);
      expect(MutableHashMap.size(sessions)).toBe(0);
      expect(MutableHashMap.size(pendingChallenges)).toBe(0);
    }),
  );

  it.effect("counts TOTP and backup codes against one cap, configurable per service", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-cap2", "cap2@example.com", "correct-password"),
      );

      const { underCap, capped } = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
            maxFailedAttempts: 2,
          });
          const { backupCodes } = yield* service.enable("user-2fa-cap2", "correct-password");

          // One wrong code leaves the challenge redeemable.
          const first = yield* service.beginChallenge("user-2fa-cap2");
          yield* Effect.flip(service.verifyTotp(first.token, "not-a-code"));
          const redeemed = yield* service.verifyBackupCode(first.token, backupCodes[0] ?? "");

          // A wrong TOTP code and a wrong backup code reach the cap of 2.
          const second = yield* service.beginChallenge("user-2fa-cap2");
          yield* Effect.flip(service.verifyTotp(second.token, "not-a-code"));
          yield* Effect.flip(service.verifyBackupCode(second.token, "wrong-backup"));
          const refused = yield* Effect.flip(
            service.verifyBackupCode(second.token, backupCodes[1] ?? ""),
          );

          return { underCap: redeemed, capped: refused };
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(underCap.userId).toBe("user-2fa-cap2");
      expect([capped._tag, capped.message]).toEqual(["MultiFactorError", "Invalid backup code"]);
      expect(MutableHashMap.size(sessions)).toBe(1);
      // The unused backup code survives the capped challenge.
      expect(
        Option.getOrUndefined(MutableHashMap.get(multiFactorRecords, "user-2fa-cap2"))?.backupCodes,
      ).toHaveLength(9);
    }),
  );

  it.effect(
    "opens the TOTP secret and redeems backup codes enrolled before a root-secret rotation",
    () =>
      Effect.gen(function* () {
        yield* atTestEpoch;
        const testContext = yield* Effect.promise(() => makeTestContext());
        yield* Effect.promise(() =>
          seedUser("user-2fa-rotated", "rotated@example.com", "correct-password"),
        );
        const config = { issuer: "TestApp", skipVerificationOnEnable: true };
        const rotated = "fedcba9876543210".repeat(4);

        yield* Effect.provide(
          Effect.gen(function* () {
            const before = yield* MultiFactor.make(config);
            const { secret, backupCodes } = yield* before.enable(
              "user-2fa-rotated",
              "correct-password",
            );

            // Without the old secret listed, nothing enrolled under it works.
            const forgotten = yield* MultiFactor.make(config).pipe(
              Effect.provide(RootSecret.layer(rotated)),
            );
            const refused = yield* Effect.result(
              forgotten.verifyBackupCode(
                (yield* forgotten.beginChallenge("user-2fa-rotated")).token,
                backupCodes[0] ?? "",
              ),
            );
            assert(Result.isFailure(refused));

            const after = yield* MultiFactor.make(config).pipe(
              Effect.provide(RootSecret.layer(rotated, { previous: [testRootSecret] })),
            );
            const redeemed = yield* after.verifyBackupCode(
              (yield* after.beginChallenge("user-2fa-rotated")).token,
              backupCodes[0] ?? "",
            );
            expect(redeemed.userId).toBe("user-2fa-rotated");
            const signedIn = yield* after.verifyTotp(
              (yield* after.beginChallenge("user-2fa-rotated")).token,
              yield* generateTotp(secret),
            );
            expect(signedIn.userId).toBe("user-2fa-rotated");
          }),
          testContext,
        ).pipe(Effect.provide(Hooks.Default));
      }),
  );

  it.effect("reseals a TOTP secret under the current root secret once its owner signs in", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-reseal", "reseal@example.com", "correct-password"),
      );
      const config = { issuer: "TestApp", skipVerificationOnEnable: true };
      const rotated = "fedcba9876543210".repeat(4);
      // The stored secret as the sealer over `rotated` alone opens it.
      const openUnderRotated = (value: string) =>
        Effect.flatMap(sealerFor("totp-secret"), (sealer) =>
          Effect.result(sealer.open(value, "user-2fa-reseal")),
        ).pipe(Effect.provide(RootSecret.layer(rotated)));

      yield* Effect.provide(
        Effect.gen(function* () {
          const before = yield* MultiFactor.make(config);
          const { secret } = yield* before.enable("user-2fa-reseal", "correct-password");
          const original = storedSecret("user-2fa-reseal");
          assert(original !== undefined);

          const after = yield* MultiFactor.make(config).pipe(
            Effect.provide(RootSecret.layer(rotated, { previous: [testRootSecret] })),
          );
          // A wrong code proves nothing, so the secret stays where it is.
          yield* Effect.flip(
            after.verifyTotp((yield* after.beginChallenge("user-2fa-reseal")).token, "000000"),
          );
          expect(storedSecret("user-2fa-reseal")).toBe(original);
          assert(Result.isFailure(yield* openUnderRotated(original)));

          yield* after.verifyTotp(
            (yield* after.beginChallenge("user-2fa-reseal")).token,
            yield* generateTotp(secret),
          );
          const resealed = storedSecret("user-2fa-reseal");
          assert(resealed !== undefined);
          expect(resealed).not.toBe(original);
          expect(yield* openUnderRotated(resealed)).toEqual(Result.succeed(secret));
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("should accept a backup code only once", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() => seedUser("user-2fa-8", "backup@example.com", "correct-password"));

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
          });

          const { backupCodes } = yield* service.enable("user-2fa-8", "correct-password");
          const [firstCode, secondCode] = backupCodes;
          assert(firstCode !== undefined && secondCode !== undefined);

          const firstChallenge = yield* service.beginChallenge("user-2fa-8");
          const firstUse = yield* service.verifyBackupCode(firstChallenge.token, firstCode);

          const secondChallenge = yield* service.beginChallenge("user-2fa-8");
          const reuse = yield* Effect.result(
            service.verifyBackupCode(secondChallenge.token, firstCode),
          );

          // A failed attempt does not consume the pending token; another code works
          const secondUse = yield* service.verifyBackupCode(secondChallenge.token, secondCode);

          expect(firstUse.userId).toBe("user-2fa-8");
          expect(reuse._tag).toBe("Failure");
          assert(Result.isFailure(reuse));
          expect(reuse.failure._tag).toBe("MultiFactorError");
          expect(secondUse.userId).toBe("user-2fa-8");
          expect(MutableHashMap.size(sessions)).toBe(2);
          expect(
            Option.getOrUndefined(MutableHashMap.get(multiFactorRecords, "user-2fa-8"))
              ?.backupCodes,
          ).toHaveLength(8);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("still redeems a backup code stored under its unpeppered digest", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-legacy", "legacy@example.com", "correct-password"),
      );

      const redeemed = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
          });
          const { backupCodes } = yield* service.enable("user-2fa-legacy", "correct-password");
          const code = backupCodes[0] ?? "";
          // Rewrite the record as a deployment before the pepper stored it.
          const record = Option.getOrUndefined(
            MutableHashMap.get(multiFactorRecords, "user-2fa-legacy"),
          );
          assert(record !== undefined, "the enrolment is stored");
          MutableHashMap.set(multiFactorRecords, "user-2fa-legacy", {
            ...record,
            backupCodes: [sha256Hex(code.replace("-", "")), ...record.backupCodes.slice(1)],
          });
          const challenge = yield* service.beginChallenge("user-2fa-legacy");
          return yield* service.verifyBackupCode(challenge.token, code);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(redeemed.userId).toBe("user-2fa-legacy");
      expect(
        Option.getOrUndefined(MutableHashMap.get(multiFactorRecords, "user-2fa-legacy"))
          ?.backupCodes,
      ).toHaveLength(9);
    }),
  );

  describe("concurrent redemptions", () => {
    it.effect("accepts one TOTP code once across concurrent challenges", () =>
      Effect.gen(function* () {
        const results = yield* Effect.promise(() =>
          race("user-2fa-race-totp", (service, { secret }) =>
            Effect.gen(function* () {
              const code = yield* generateTotp(secret);
              const first = yield* service.beginChallenge("user-2fa-race-totp");
              const second = yield* service.beginChallenge("user-2fa-race-totp");

              return [
                service.verifyTotp(first.token, code),
                service.verifyTotp(second.token, code),
              ];
            }),
          ),
        );
        expect(results.filter(Result.isSuccess)).toHaveLength(1);
        expect(MutableHashMap.size(sessions)).toBe(1);
      }),
    );

    it.effect("accepts one backup code once across concurrent challenges", () =>
      Effect.gen(function* () {
        const results = yield* Effect.promise(() =>
          race("user-2fa-race-backup", (service, { backupCodes }) =>
            Effect.gen(function* () {
              const first = yield* service.beginChallenge("user-2fa-race-backup");
              const second = yield* service.beginChallenge("user-2fa-race-backup");

              return [
                service.verifyBackupCode(first.token, backupCodes[0] ?? ""),
                service.verifyBackupCode(second.token, backupCodes[0] ?? ""),
              ];
            }),
          ),
        );
        expect(results.filter(Result.isSuccess)).toHaveLength(1);
        expect(MutableHashMap.size(sessions)).toBe(1);
        expect(
          Option.getOrUndefined(MutableHashMap.get(multiFactorRecords, "user-2fa-race-backup"))
            ?.backupCodes,
        ).toHaveLength(9);
      }),
    );

    it.effect("creates one session from one challenge redeemed concurrently with two codes", () =>
      Effect.gen(function* () {
        const results = yield* Effect.promise(() =>
          race("user-2fa-race-pending", (service, { backupCodes }) =>
            Effect.gen(function* () {
              const challenge = yield* service.beginChallenge("user-2fa-race-pending");

              return [
                service.verifyBackupCode(challenge.token, backupCodes[0] ?? ""),
                service.verifyBackupCode(challenge.token, backupCodes[1] ?? ""),
              ];
            }),
          ),
        );
        expect(results.filter(Result.isSuccess)).toHaveLength(1);
        expect(MutableHashMap.size(sessions)).toBe(1);
      }),
    );
  });

  it.effect("should invalidate old backup codes on regeneration", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() => seedUser("user-2fa-9", "regen@example.com", "correct-password"));

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
            backupCodeCount: 4,
          });

          const { backupCodes: oldCodes } = yield* service.enable("user-2fa-9", "correct-password");

          const wrongPassword = yield* Effect.result(
            service.regenerateBackupCodes("user-2fa-9", "wrong-password"),
          );

          const newCodes = yield* service.regenerateBackupCodes("user-2fa-9", "correct-password");

          const [oldCode] = oldCodes;
          const [newCode] = newCodes;
          assert(oldCode !== undefined && newCode !== undefined);
          const challenge = yield* service.beginChallenge("user-2fa-9");
          const oldCodeResult = yield* Effect.result(
            service.verifyBackupCode(challenge.token, oldCode),
          );
          const newCodeResult = yield* service.verifyBackupCode(challenge.token, newCode);

          expect(wrongPassword._tag).toBe("Failure");
          assert(Result.isFailure(wrongPassword));
          expect(wrongPassword.failure._tag).toBe("InvalidCredentialsError");
          expect(newCodes).toHaveLength(4);
          expect(newCodes).not.toEqual(oldCodes);
          expect(oldCodeResult._tag).toBe("Failure");
          expect(newCodeResult.userId).toBe("user-2fa-9");
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("should not begin a challenge for a user without verified multi-factor", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-2fa-10", "nochallenge@example.com", "correct-password"),
      );

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({ issuer: "TestApp" });

          const withoutRecord = yield* Effect.result(service.beginChallenge("user-2fa-10"));

          // Enabled but not yet confirmed: still not challengeable
          yield* service.enable("user-2fa-10", "correct-password");
          const unverified = yield* Effect.result(service.beginChallenge("user-2fa-10"));

          expect(withoutRecord._tag).toBe("Failure");
          assert(Result.isFailure(withoutRecord));
          expect(withoutRecord.failure._tag).toBe("MultiFactorError");
          expect(unverified._tag).toBe("Failure");
          assert(Result.isFailure(unverified));
          expect(unverified.failure._tag).toBe("MultiFactorError");
          expect(MutableHashMap.size(pendingChallenges)).toBe(0);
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
      yield* atTestEpoch;
      const links = MutableHashMap.empty<string, SsoSession>();
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() => seedUser("user-sso", "sso@example.com", "correct-password"));
      const result = yield* Effect.gen(function* () {
        const service = yield* MultiFactor.make({
          issuer: "TestApp",
          skipVerificationOnEnable: true,
        });
        const { secret } = yield* service.enable("user-sso", "correct-password");
        const challenge = yield* service.beginChallenge("user-sso");
        const link = linked(challenge.token, endedAt);
        MutableHashMap.set(links, link.id, link);
        const code = yield* generateTotp(secret);
        return yield* Effect.result(service.verifyTotp(challenge.token, code));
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

describe("MultiFactorService with TOTP secret encryption", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifiers);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(multiFactorRecords);
    MutableHashMap.clear(pendingChallenges);
    MutableHashMap.clear(pendingAttempts);
    MutableHashMap.clear(sessions);
  });

  it.effect("should enroll and verify TOTP with { secret } encryption", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-enc-1", "enc-totp@example.com", "correct-password"),
      );

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: false,
            encryptSecret: { secret: Redacted.make("totp-encryption-secret-32-bytes!!") },
          });

          const enableResult = yield* service.enable("user-enc-1", "correct-password");

          // Confirm with the previous time step's code (within the default ±1
          // window) so the challenge verification below can use the current
          // step's code without tripping the replay guard.
          const currentCounter = Math.floor((yield* Clock.currentTimeMillis) / 1000 / 30);
          const confirmCode = yield* generateHotp(enableResult.secret, currentCounter - 1);
          yield* service.confirmEnable("user-enc-1", confirmCode);

          const enabled = yield* service.isEnabled("user-enc-1");

          const challenge = yield* service.beginChallenge("user-enc-1");
          const verifyCode = yield* generateTotp(enableResult.secret);
          const verifyResult = yield* service.verifyTotp(challenge.token, verifyCode);

          expect(enabled).toBe(true);
          expect(verifyResult.userId).toBe("user-enc-1");
          expect(MutableHashMap.size(sessions)).toBe(1);

          // The stored secret must be ciphertext, not the plaintext base32 secret
          const record = Option.getOrUndefined(
            MutableHashMap.get(multiFactorRecords, "user-enc-1"),
          );
          expect(record?.secret).toBeDefined();
          expect(record?.secret).not.toBe(enableResult.secret);
          expect(record?.secret).not.toMatch(/^[A-Z2-7]+=*$/);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("should enroll and verify TOTP with a custom { cipher }", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-enc-2", "enc-cipher@example.com", "correct-password"),
      );

      yield* Effect.provide(
        Effect.gen(function* () {
          const cipher = yield* Effect.orDie(Cipher.aes256GcmCipher("custom-cipher-secret"));
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
            encryptSecret: { cipher },
          });

          const enableResult = yield* service.enable("user-enc-2", "correct-password");

          const challenge = yield* service.beginChallenge("user-enc-2");
          const code = yield* generateTotp(enableResult.secret);
          const verifyResult = yield* service.verifyTotp(challenge.token, code);

          expect(verifyResult.userId).toBe("user-enc-2");

          // Stored secret is ciphertext
          const record = Option.getOrUndefined(
            MutableHashMap.get(multiFactorRecords, "user-enc-2"),
          );
          expect(record?.secret).not.toBe(enableResult.secret);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect(
    "should return plaintext secret and valid totpUri from enable even with encryption",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        yield* Effect.promise(() =>
          seedUser("user-enc-3", "enc-uri@example.com", "correct-password"),
        );

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* MultiFactor.make({
              issuer: "TestApp",
              encryptSecret: { secret: Redacted.make("totp-encryption-secret-32-bytes!!") },
            });
            return yield* service.enable("user-enc-3", "correct-password");
          }),
          testContext,
        ).pipe(Effect.provide(Hooks.Default));

        // The returned secret is plaintext base32 (for QR code display)
        expect(result.secret).toMatch(/^[A-Z2-7]+=*$/);
        // The totpUri uses the plaintext secret
        expect(result.totpUri).toContain(result.secret);
        expect(result.totpUri).toContain("otpauth://totp/");
      }),
  );

  it.effect("should accept backup code redemption when secret is encrypted", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      yield* Effect.promise(() =>
        seedUser("user-enc-4", "enc-backup@example.com", "correct-password"),
      );

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* MultiFactor.make({
            issuer: "TestApp",
            skipVerificationOnEnable: true,
            encryptSecret: { secret: Redacted.make("totp-encryption-secret-32-bytes!!") },
          });

          const { backupCodes } = yield* service.enable("user-enc-4", "correct-password");
          const [backupCode] = backupCodes;
          assert(backupCode !== undefined);

          const challenge = yield* service.beginChallenge("user-enc-4");
          return yield* service.verifyBackupCode(challenge.token, backupCode);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result.userId).toBe("user-enc-4");
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );
});

/** Run `program` with a fresh service over the shared stores, with `hooks`. */
const run = async <A, E>(
  program: (service: typeof MultiFactor.MultiFactorService.Service) => Effect.Effect<A, E>,
  hooks = Hooks.Default,
) => {
  const testContext = await makeTestContext();
  return Effect.runPromise(
    Effect.provide(
      Effect.flatMap(MultiFactor.make({ issuer: "TestApp" }), program),
      testContext,
    ).pipe(Effect.provide(hooks)),
  );
};

/** The outcome of a call: its error's tag, or "ok". */
const outcome = <A, E extends { readonly _tag: string }>(effect: Effect.Effect<A, E>) =>
  Effect.match(effect, { onSuccess: () => "ok", onFailure: (error) => error._tag });

/** A right code for the time step after the current one, which confirming did not spend. */
const nextCode = (secret: string) =>
  Effect.flatMap(Clock.currentTimeMillis, (now) =>
    generateHotp(secret, Math.floor(now / 30_000) + 1),
  );

/** Enrol and confirm `userId`, answering the plaintext secret and backup codes. */
const enrol = (service: typeof MultiFactor.MultiFactorService.Service, userId: string) =>
  Effect.gen(function* () {
    const enabled = yield* service.enable(userId, "correct-password");
    yield* service.confirmEnable(userId, yield* generateTotp(enabled.secret));

    return enabled;
  });

describe("MultiFactorService enrolment and re-authentication", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifiers);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(multiFactorRecords);
    MutableHashMap.clear(pendingChallenges);
    MutableHashMap.clear(pendingAttempts);
    MutableHashMap.clear(sessions);
  });

  it.effect("keeps only the newest pending challenge redeemable", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() => seedUser("mfa-4", "mfa-4@example.com", "correct-password"));
      const outcomes = yield* Effect.promise(() =>
        run((service) =>
          Effect.gen(function* () {
            const { secret } = yield* enrol(service, "mfa-4");
            const older = yield* service.beginChallenge("mfa-4");
            const newer = yield* service.beginChallenge("mfa-4");
            const code = yield* nextCode(secret);

            return [
              yield* outcome(service.verifyTotp(older.token, code)),
              yield* outcome(service.verifyTotp(newer.token, code)),
            ];
          }),
        ),
      );
      expect(outcomes).toEqual(["MultiFactorError", "ok"]);
    }),
  );

  it.effect("refuses confirmEnable on a verified enrolment, without reopening its time step", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() => seedUser("mfa-5", "mfa-5@example.com", "correct-password"));
      const outcomes = yield* Effect.promise(() =>
        run((service) =>
          Effect.gen(function* () {
            const { secret } = yield* enrol(service, "mfa-5");
            const before = Option.map(
              MutableHashMap.get(multiFactorRecords, "mfa-5"),
              (record) => record.lastUsedCounter,
            );
            const again = yield* outcome(
              service.confirmEnable("mfa-5", yield* generateTotp(secret)),
            );
            const wrong = yield* outcome(service.confirmEnable("mfa-5", "000000"));

            const after = Option.map(
              MutableHashMap.get(multiFactorRecords, "mfa-5"),
              (record) => record.lastUsedCounter,
            );
            return { again, wrong, before, after };
          }),
        ),
      );
      expect(outcomes.again).toBe("MultiFactorAlreadyEnabledError");
      expect(outcomes.wrong).toBe("MultiFactorAlreadyEnabledError");
      expect(outcomes.after).toEqual(outcomes.before);
    }),
  );

  it.effect("gates every confirmEnable code on beforeAuthenticate", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() => seedUser("mfa-6", "mfa-6@example.com", "correct-password"));
      const seen: Array<AuthenticateAttempt> = [];
      const outcomes = yield* Effect.promise(() =>
        run(
          (service) =>
            Effect.gen(function* () {
              const { secret } = yield* service.enable("mfa-6", "correct-password");
              const wrong = yield* Effect.forEach(
                Array.makeBy(2, () => undefined),
                () => outcome(service.confirmEnable("mfa-6", "000000")),
                { concurrency: 1 },
              );
              const right = yield* outcome(
                service.confirmEnable("mfa-6", yield* generateTotp(secret)),
              );

              return { wrong, right, enabled: yield* service.isEnabled("mfa-6") };
            }),
          authenticateGate(seen, false),
        ),
      );
      expect(outcomes.wrong).toEqual(Array.makeBy(2, () => "MultiFactorError"));
      expect(outcomes.right).toBe("ok");
      expect(outcomes.enabled).toBe(true);
      // The enable's password check, then each of the three codes.
      expect(seen.map((attempt) => attempt.method)).toEqual([
        "email-password",
        ...Array.makeBy(3, () => "second-factor"),
      ]);
    }),
  );

  it.effect("gates every password re-authentication on beforeAuthenticate, before comparing", () =>
    Effect.gen(function* () {
      yield* Effect.promise(() => seedUser("mfa-7", "mfa-7@example.com", "correct-password"));
      const seen: Array<AuthenticateAttempt> = [];
      const outcomes = yield* Effect.promise(() =>
        run(
          (service) =>
            Effect.all(
              [
                outcome(service.enable("mfa-7", "wrong-password")),
                outcome(service.regenerateBackupCodes("mfa-7", "wrong-password")),
                outcome(service.disable("mfa-7", "wrong-password")),
              ],
              { concurrency: 1 },
            ),
          authenticateGate(seen, true),
        ),
      );
      expect(outcomes).toEqual(["RateLimitError", "RateLimitError", "RateLimitError"]);
      expect(seen).toEqual(
        Array.makeBy(3, () => ({
          method: "email-password",
          identifier: { type: "user", value: "mfa-7" },
          userId: "mfa-7",
        })),
      );
    }),
  );
});
