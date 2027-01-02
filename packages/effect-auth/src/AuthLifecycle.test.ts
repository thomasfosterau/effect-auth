import { memoryUserUpdates } from "./testing/MemoryStores.ts";
import { assert, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Cause from "effect/Cause";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Struct from "effect/Struct";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { type DeliveryFailure, Hooks, makePlugin } from "./Hooks.ts";
import { AuthError, EmailVerificationError, InvalidCredentialsError } from "./Errors.ts";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import { RateLimitStore } from "./RateLimit.ts";
import { memoryRateLimitStore } from "./testing/MemoryStores.ts";
import * as AuthLifecycle from "./AuthLifecycle.ts";
import {
  type EmailVerification,
  type EmailVerificationConfig,
  EmailVerificationStore,
  EmailVerificationService,
} from "./email/EmailVerification.ts";
import * as EmailVerificationModule from "./email/EmailVerification.ts";
import {
  type Identifier,
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
} from "./Identifier.ts";
import { PasswordHasher } from "./password/Password.ts";
import * as Password from "./password/Password.ts";
import { make, SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import { UserStore } from "./UserStore.ts";
import { UserServiceStore, UserService } from "./User.ts";
import * as UserModule from "./User.ts";
import type { Session, SessionConfig, User } from "./Types.ts";
import {
  EmailPasswordService,
  EmailPasswordStore,
  type CreateUserInput,
  type EmailPasswordConfig,
} from "./email/EmailPassword.ts";
import * as EmailPassword from "./email/EmailPassword.ts";
import { enrolledGate, testChallenge } from "./testing/SecondFactor.ts";
import { inlineDeliveryScheduler } from "./testing/Delivery.ts";
import { ApiKeyStore } from "./ApiKey.ts";
import { MultiFactorStore } from "./multifactor/MultiFactor.ts";
import { memoryApiKeyStore, memoryMultiFactorStore } from "./testing/MemoryStores.ts";
import { memorySessionStore } from "./testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";
import { definedKeys } from "./DefinedKeys.ts";
import { atTestEpoch } from "./testing/TestEpoch.ts";

/** The no-op hooks, with the detached sends run in place so a test reads them on return. */
const TestHooks = Layer.merge(Hooks.Unthrottled, inlineDeliveryScheduler);

const users = MutableHashMap.empty<string, User>();
const identifierRecords = MutableHashMap.empty<string, Identifier>();
const passwordHashes = MutableHashMap.empty<string, string>();
const sessions = MutableHashMap.empty<string, Session>();
const verifications = MutableHashMap.empty<string, EmailVerification>();
const sentEmails: Array<{ email: string; token: string }> = [];

const identifierStore = memoryIdentifierStore(identifierRecords);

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
  createUser: ({ name, attributes }: CreateUserInput) =>
    Effect.sync(() => {
      const id = `user-${MutableHashMap.size(users) + 1}`;
      const user: User = {
        id,
        ...(name !== undefined && { name }),
        createdAt: DateTime.nowUnsafe(),
        updatedAt: DateTime.nowUnsafe(),
        attributes: attributes ?? {},
      };
      MutableHashMap.set(users, id, user);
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

const emailVerificationStore = {
  create: (verification: EmailVerification) =>
    Effect.sync(() => {
      MutableHashMap.set(verifications, verification.token, verification);
      return verification;
    }),

  get: (token: string) => Effect.sync(() => MutableHashMap.get(verifications, token)),

  consume: (token: string) =>
    Effect.sync(() => {
      const found = Option.getOrNull(MutableHashMap.get(verifications, token));
      MutableHashMap.remove(verifications, token);
      return Option.fromNullishOr(found);
    }),

  delete: (token: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(verifications, token);
    }),

  deleteByUserId: (userId: string) =>
    Effect.sync(() => {
      MutableHashMap.forEach(verifications, (verification, token) => {
        if (verification.userId === userId) {
          MutableHashMap.remove(verifications, token);
        }
      });
    }),

  getLatestByUserId: (userId: string) =>
    Effect.sync(() => {
      let latest = Option.none<EmailVerification>();
      MutableHashMap.forEach(verifications, (verification) => {
        if (
          verification.userId === userId &&
          !Option.exists(latest, (emailVerification) =>
            DateTime.isGreaterThanOrEqualTo(emailVerification.createdAt, verification.createdAt),
          )
        ) {
          latest = Option.some(verification);
        }
      });
      return latest;
    }),
};

const userServiceStore = {
  get: (userId: string) => Effect.sync(() => MutableHashMap.get(users, userId)),

  update: (user: User) =>
    Effect.sync(() => {
      MutableHashMap.set(users, user.id, user);
      return user;
    }),

  ...memoryUserUpdates(users),
  delete: (userId: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(users, userId);
    }),
};

const sessionConfig: SessionConfig = {
  sessionExpiresIn: {
    activePeriod: 1000 * 60 * 60 * 24,
    idlePeriod: 1000 * 60 * 60 * 12,
  },
};

const makeTestContext = async (
  emailPasswordConfig: EmailPasswordConfig = {},
  options: {
    /** Replaces the verification `sendEmail`, which by default records into `sentEmails`. */
    readonly sendEmail?: EmailVerificationConfig["sendEmail"];
    /** The `Hooks` the verification and email-password services run. Default `Hooks.Unthrottled`. */
    readonly hooks?: Layer.Layer<Hooks>;
    /** The `UserService` config (built after, and not seen by, `EmailPasswordService`). */
    readonly userService?: UserModule.UserServiceConfig;
    /** The verification resends' `resendCooldown`. Default: the service's. */
    readonly resendCooldown?: number;
  } = {},
) => {
  const hasher = Password.pbkdf2Hasher({ iterations: 1000 });

  const cryptoContext = PlatformCrypto.context();

  const sessionManager = await Effect.runPromise(
    Effect.provide(
      make(sessionConfig),
      Context.merge(
        Context.merge(Context.make(SessionStore, sessionStore), Context.make(UserStore, userStore)),
        cryptoContext,
      ),
    ).pipe(Effect.provide(TestHooks)),
  );

  const emailVerificationService = await Effect.runPromise(
    Effect.provide(
      EmailVerificationModule.make({
        sendEmail:
          options.sendEmail ??
          ((email, token) =>
            Effect.sync(() => {
              sentEmails.push({ email, token });
            })),
        ...(options.resendCooldown !== undefined && { resendCooldown: options.resendCooldown }),
      }),
      Context.add(
        Context.merge(Context.make(EmailVerificationStore, emailVerificationStore), cryptoContext),
        RateLimitStore,
        memoryRateLimitStore(),
      ),
    ).pipe(Effect.provide(options.hooks ?? Hooks.Unthrottled)),
  );

  const emailPasswordService = await Effect.runPromise(
    Effect.provide(
      EmailPassword.make(emailPasswordConfig),
      Context.merge(
        Context.merge(
          Context.make(EmailPasswordStore, emailPasswordStore),
          Context.make(IdentifierStore, identifierStore),
        ),
        Context.merge(
          Context.make(UserStore, userStore),
          Context.merge(
            Context.make(PasswordHasher, hasher),
            Context.make(SessionService, sessionManager),
          ),
        ),
      ).pipe(Context.merge(cryptoContext)),
    ).pipe(Effect.provide(options.hooks ?? Hooks.Unthrottled)),
  );

  const userService = await Effect.runPromise(
    Effect.provide(
      UserModule.make(options.userService),
      Context.make(UserServiceStore, userServiceStore),
    ),
  );

  return Context.merge(
    Context.add(cryptoContext, RateLimitStore, memoryRateLimitStore()),
    Context.merge(
      Context.make(SessionService, sessionManager),
      Context.merge(
        Context.make(SessionStore, sessionStore),
        Context.merge(
          Context.merge(
            Context.make(UserStore, userStore),
            Context.make(IdentifierStore, identifierStore),
          ),
          Context.merge(
            Context.make(EmailPasswordService, emailPasswordService),
            Context.merge(
              Context.make(EmailPasswordStore, emailPasswordStore),
              Context.merge(
                Context.make(EmailVerificationStore, emailVerificationStore),
                Context.merge(
                  Context.make(EmailVerificationService, emailVerificationService),
                  Context.merge(
                    Context.make(UserServiceStore, userServiceStore),
                    Context.merge(
                      Context.make(UserService, userService),
                      Context.make(PasswordHasher, hasher),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    ),
  );
};

describe("AuthLifecycleService", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
    MutableHashMap.clear(verifications);
    sentEmails.splice(0, sentEmails.length);
  });

  it.effect("should sign up and require verification when configured", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() =>
        makeTestContext({ requireEmailVerification: true }),
      );

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* AuthLifecycle.make();

          return yield* service.signUp({
            email: "new@example.com",
            password: "strong-password-123",
            name: "New User",
          });
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result.needsEmailVerification).toBe(true);
      expect(result.session).toBeUndefined();
      expect(sentEmails.length).toBe(1);
      expect(sentEmails[0]?.email).toBe("new@example.com");
      // Sign-up claims an (unverified) email identifier for the new user.
      expect(findEmailIdentifier("new@example.com")).toEqual(
        Option.some(expect.objectContaining({ userId: result.user.id, verified: false })),
      );
    }),
  );

  it.effect("a sign-up for an address held unverified answers with none of the holder's data", () =>
    Effect.gen(function* () {
      yield* atTestEpoch;
      const testContext = yield* Effect.promise(() =>
        makeTestContext({ requireEmailVerification: true }),
      );

      // An earlier sign-up for the address whose verification never completed,
      // with a profile of its own.
      const pending: User = {
        id: "user-pending",
        name: "Pending Holder",
        image: "https://example.com/pending.png",
        createdAt: DateTime.makeUnsafe("2020-01-01T00:00:00Z"),
        updatedAt: DateTime.makeUnsafe("2021-01-01T00:00:00Z"),
        attributes: { plan: "enterprise", secret: "holder-only" },
      };
      MutableHashMap.set(users, pending.id, pending);
      addEmailIdentifier(pending.id, "pending@example.com", false);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* AuthLifecycle.make();
          return yield* service.signUp({
            email: "  Pending@Example.com ",
            password: "strong-password-123",
            name: "Probe",
            attributes: { plan: "free" },
          });
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      // The answer is a stand-in built from the caller's own input: a fresh id,
      // the submitted name and attributes, no image, and one new timestamp.
      expect(result.user.id).not.toBe(pending.id);
      expect(result.user.id).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
      );
      expect(result.user.name).toBe("Probe");
      expect(result.user.image).toBeUndefined();
      expect(result.user.attributes).toEqual({ plan: "free" });
      expect(result.user.createdAt).toEqual(result.user.updatedAt);
      expect(DateTime.toEpochMillis(result.user.createdAt)).toBeGreaterThan(
        DateTime.toEpochMillis(pending.updatedAt),
      );
      expect(result.identifier).toEqual({ type: "email", value: "pending@example.com" });
      expect(result.needsEmailVerification).toBe(true);
      expect(result.session).toBeUndefined();
      // The holder's record is untouched, and the verification is re-issued to
      // the holder, not to the stand-in.
      expect(Option.getOrUndefined(MutableHashMap.get(users, pending.id))).toEqual(pending);
      expect(sentEmails.map((sent) => sent.email)).toEqual(["pending@example.com"]);
      expect(
        Array.fromIterable(MutableHashMap.values(verifications)).map((value) => value.userId),
      ).toEqual([pending.id]);
    }),
  );

  it.effect("a sign-up for an address held verified fails with EmailInUseError", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() =>
        makeTestContext({ requireEmailVerification: true }),
      );

      const holder: User = {
        id: "user-holder",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, holder.id, holder);
      addEmailIdentifier(holder.id, "held@example.com", true);

      const error = yield* Effect.flip(
        Effect.provide(
          Effect.gen(function* () {
            const service = yield* AuthLifecycle.make();
            return yield* service.signUp({
              email: "held@example.com",
              password: "strong-password-123",
            });
          }),
          testContext,
        ),
      ).pipe(Effect.provide(TestHooks));

      expect(error._tag).toBe("EmailInUseError");
      expect(sentEmails).toEqual([]);
    }),
  );

  it.effect("should return verification-needed on sign-in and resend when enabled", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() =>
        makeTestContext({ requireEmailVerification: true }),
      );

      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const hashResult = yield* hasher.hash("password-123-strong");

      const user: User = {
        id: "user-sign-in-unverified",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };

      MutableHashMap.set(users, user.id, user);
      addEmailIdentifier(user.id, "signin@example.com", false);
      MutableHashMap.set(passwordHashes, user.id, hashResult.hash);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* AuthLifecycle.make({
            sendOnSignIn: true,
          });

          return yield* service.signIn({
            email: "signin@example.com",
            password: "password-123-strong",
          });
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result.needsEmailVerification).toBe(true);
      expect(result.session).toBeUndefined();
      expect(result.user.id).toBe(user.id);
      expect(sentEmails.length).toBe(1);
      expect(sentEmails[0]?.email).toBe("signin@example.com");
    }),
  );

  // The default 60 s resend cooldown: a second sign-in and a duplicate
  // sign-up inside it answer as before and send nothing more.
  it.effect("holds the sign-in and sign-up resends back inside the cooldown, answering alike", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() =>
        makeTestContext({ requireEmailVerification: true }),
      );
      const hashResult = yield* Password.pbkdf2Hasher({ iterations: 1000 }).hash(
        "password-123-strong",
      );
      MutableHashMap.set(users, "user-cooldown", {
        id: "user-cooldown",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-cooldown", "cooldown@example.com", false);
      MutableHashMap.set(passwordHashes, "user-cooldown", hashResult.hash);

      const results = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* AuthLifecycle.make({
            sendOnSignIn: true,
          });

          const signIn = service.signIn({
            email: "cooldown@example.com",
            password: "password-123-strong",
          });
          return [
            yield* signIn,
            yield* signIn,
            yield* service.signUp({
              email: "cooldown@example.com",
              password: "password-456-strong",
            }),
          ];
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(results.map((result) => result.needsEmailVerification)).toEqual([true, true, true]);
      expect(sentEmails.map((sent) => sent.email)).toEqual(["cooldown@example.com"]);
      expect(MutableHashMap.size(verifications)).toBe(1);
    }),
  );

  // The per-recipient cap: past five resends in the hour, a sign-in and
  // a duplicate sign-up answer as before and send nothing more.
  it.effect("holds the sign-in and sign-up resends back past the send cap, answering alike", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() =>
        makeTestContext({ requireEmailVerification: true }, { resendCooldown: 0 }),
      );
      const hashResult = yield* Password.pbkdf2Hasher({ iterations: 1000 }).hash(
        "password-123-strong",
      );
      MutableHashMap.set(users, "user-capped", {
        id: "user-capped",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      });
      addEmailIdentifier("user-capped", "capped@example.com", false);
      MutableHashMap.set(passwordHashes, "user-capped", hashResult.hash);

      const results = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* AuthLifecycle.make({
            sendOnSignIn: true,
          });
          const signIn = service.signIn({
            email: "capped@example.com",
            password: "password-123-strong",
          });
          const signUp = service.signUp({
            email: "capped@example.com",
            password: "password-456-strong",
          });
          return yield* Effect.all([signIn, signIn, signIn, signIn, signIn, signIn, signUp], {
            concurrency: 1,
          });
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(results.map((result) => result.needsEmailVerification)).toEqual(
        Array.makeBy(7, () => true),
      );
      expect(sentEmails.map((sent) => sent.email)).toEqual(
        Array.makeBy(5, () => "capped@example.com"),
      );
    }),
  );

  it.effect("should verify token and auto sign in", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const user: User = {
        id: "user-verify",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };

      MutableHashMap.set(users, user.id, user);
      addEmailIdentifier(user.id, "verify@example.com", false);

      const token = yield* Effect.provide(
        Effect.gen(function* () {
          const verification = yield* EmailVerificationService;
          const created = yield* verification.createVerification(user.id, "verify@example.com");

          return created.token;
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* AuthLifecycle.make({
            autoSignInAfterVerification: true,
          });
          return yield* service.verifyEmail({ token });
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result.user.id).toBe(user.id);
      expect(result.session).toBeDefined();
      expect(result.needsEmailVerification).toBe(false);
      // The email identifier was promoted to verified.
      expect(
        Option.map(findEmailIdentifier("verify@example.com"), (found) => found.verified),
      ).toEqual(Option.some(true));
    }),
  );

  it.effect(
    "answers the sign-in after verification with a challenge when the gate requires one",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const now = yield* DateTime.now;
        const user: User = { id: "user-gated", createdAt: now, updatedAt: now, attributes: {} };
        MutableHashMap.set(users, user.id, user);
        addEmailIdentifier(user.id, "gated@example.com", false);
        const challenged: Array<string> = [];

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const verification = yield* EmailVerificationService;
            const created = yield* verification.createVerification(user.id, "gated@example.com");
            const service = yield* AuthLifecycle.make({ autoSignInAfterVerification: true });
            return yield* service.verifyEmail({ token: created.token });
          }),
          testContext,
        ).pipe(Effect.provide(Layer.merge(TestHooks, enrolledGate(challenged))));

        expect(result.secondFactor).toEqual(testChallenge);
        expect(result.session).toBeUndefined();
        expect(challenged).toEqual([user.id]);
        expect(
          Option.map(findEmailIdentifier("gated@example.com"), (found) => found.verified),
        ).toEqual(Option.some(true));
      }),
  );

  it.effect("follows the password service's requireEmailVerification", () =>
    Effect.gen(function* () {
      const context = yield* Effect.promise(() =>
        makeTestContext({ requireEmailVerification: true }),
      );
      const { signedUp, signedIn } = yield* Effect.gen(function* () {
        const service = yield* AuthLifecycle.make();
        const input = { email: "policy@example.com", password: "strong-password-123" };
        const first = yield* service.signUp(input);
        const second = yield* service.signIn(input);

        return { signedUp: first, signedIn: second };
      }).pipe(Effect.provide(context), Effect.provide(TestHooks));

      expect(signedUp.needsEmailVerification).toBe(true);
      expect(sentEmails.map((sent) => sent.email)).toEqual(["policy@example.com"]);
      expect(signedIn.needsEmailVerification).toBe(true);
      expect(signedIn.session).toBeUndefined();
    }),
  );

  it.effect.each([
    { lifecycle: true, password: false },
    { lifecycle: false, password: true },
  ])(
    "refuses to build when the two settings disagree (lifecycle: $lifecycle, password: $password)",
    ({ lifecycle, password }) =>
      Effect.gen(function* () {
        const context = yield* Effect.promise(() =>
          makeTestContext({ requireEmailVerification: password }),
        );
        const exit = yield* AuthLifecycle.make({ requireEmailVerification: lifecycle }).pipe(
          Effect.provide(context),
          Effect.provide(TestHooks),
          Effect.exit,
        );
        assert(Exit.isFailure(exit));
        expect(Cause.squash(exit.cause)).toBeInstanceOf(AuthLifecycle.AuthLifecycleConfigError);
      }),
  );

  it.effect("keeps its own setting over a password service that does not say", () =>
    Effect.gen(function* () {
      const context = yield* Effect.promise(() => makeTestContext());
      const { requireEmailVerification: _unsaid, ...silent } = Context.get(
        context,
        EmailPasswordService,
      );
      const result = yield* Effect.gen(function* () {
        const service = yield* AuthLifecycle.make({ requireEmailVerification: true });
        return yield* service.signUp({
          email: "silent@example.com",
          password: "strong-password-123",
        });
      }).pipe(
        Effect.provideService(EmailPasswordService, silent),
        Effect.provide(context),
        Effect.provide(TestHooks),
      );

      expect(result.needsEmailVerification).toBe(true);
    }),
  );

  it.effect("should sign in verified users normally", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() =>
        makeTestContext({ requireEmailVerification: true }),
      );

      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const hashResult = yield* hasher.hash("verified-password-123");

      const user: User = {
        id: "user-verified",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };

      MutableHashMap.set(users, user.id, user);
      addEmailIdentifier(user.id, "verified@example.com", true);
      MutableHashMap.set(passwordHashes, user.id, hashResult.hash);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* AuthLifecycle.make();

          return yield* service.signIn({
            email: "verified@example.com",
            password: "verified-password-123",
          });
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result.needsEmailVerification).toBe(false);
      expect(result.session).toBeDefined();
      expect(result.user.id).toBe(user.id);
    }),
  );
});

/** A `Hooks` layer recording the user id each verification hook sees. */
const recordingVerificationHooks = (calls: Array<readonly [string, string]>) =>
  Layer.effect(
    Hooks,
    Effect.gen(function* () {
      const base = yield* Hooks;

      return {
        ...base,
        beforeCreateVerification: (args) =>
          Effect.sync(() => void calls.push(["before", args.userId])).pipe(Effect.as(args)),
        afterCreateVerification: (args) =>
          Effect.sync(() => void calls.push(["after", args.userId])).pipe(Effect.as(args)),
      } satisfies typeof Hooks.Service;
    }),
  ).pipe(Layer.provide(Hooks.Default));

describe("AuthLifecycleService.signUp for a held address under antiEnumeration", () => {
  const HELD = "held@example.com";
  const FRESH = "fresh@example.com";
  const PASSWORD = "strong-password-123";

  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
    MutableHashMap.clear(verifications);
    sentEmails.splice(0, sentEmails.length);
  });

  /** The address's holder: a user who signed up with HELD earlier. */
  const seedHolder = (verified: boolean): User => {
    const holder: User = {
      id: "user-holder",
      createdAt: DateTime.nowUnsafe(),
      updatedAt: DateTime.nowUnsafe(),
      attributes: {},
    };
    MutableHashMap.set(users, holder.id, holder);
    addEmailIdentifier(holder.id, HELD, verified);
    return holder;
  };

  /** A fresh sign-up for FRESH, then one for HELD, through one service. */
  const signUpFreshThenHeld = (
    config: AuthLifecycle.AuthLifecycleConfig,
    context: Awaited<ReturnType<typeof makeTestContext>>,
  ) =>
    Effect.gen(function* () {
      const service = yield* AuthLifecycle.make(config);
      const fresh = yield* service.signUp({ email: FRESH, password: PASSWORD, name: "Probe" });
      const held = yield* service.signUp({ email: HELD, password: PASSWORD, name: "Probe" });

      return { fresh, held };
    }).pipe(Effect.provide(context), Effect.provide(TestHooks));

  it.each([
    { holder: "verified", verified: true },
    { holder: "unverified", verified: false },
  ])(
    "the $holder holder gets the existing-account notice, and no verification record or link",
    async ({ verified }) => {
      const holder = seedHolder(verified);
      const hookCalls: Array<readonly [string, string]> = [];
      const context = await makeTestContext(
        { antiEnumeration: true, requireEmailVerification: true },
        { hooks: recordingVerificationHooks(hookCalls) },
      );
      const notices: string[] = [];

      const { fresh, held } = await Effect.runPromise(
        signUpFreshThenHeld(
          {
            sendExistingAccountNotice: (email) => Effect.sync(() => void notices.push(email)),
          },
          context,
        ),
      );

      // The held address is answered by a stand-in no row backs, in the shape
      // a fresh sign-up gets.
      expect(held.user.id).not.toBe(holder.id);
      expect(MutableHashMap.has(users, held.user.id)).toBe(false);
      expect(Struct.keys(held)).toEqual(Struct.keys(fresh));
      expect(held.identifier).toEqual({ type: "email", value: HELD });
      expect(held.needsEmailVerification).toBe(true);
      expect(fresh.needsEmailVerification).toBe(true);
      expect(held.session).toBeUndefined();
      expect(fresh.session).toBeUndefined();

      // One verification record, for the fresh user; none for the stand-in.
      const records = Array.fromIterable(MutableHashMap.values(verifications));
      expect(records.map((record) => [record.userId, record.email])).toEqual([
        [fresh.user.id, FRESH],
      ]);
      expect(records.every((record) => MutableHashMap.has(users, record.userId))).toBe(true);
      // The verification hooks never see the stand-in's id.
      expect(hookCalls).toEqual([
        ["before", fresh.user.id],
        ["after", fresh.user.id],
      ]);

      // The holder gets the notice and no link; the fresh address gets its link.
      expect(notices).toEqual([HELD]);
      expect(sentEmails.map((sent) => sent.email)).toEqual([FRESH]);

      // That link verifies the fresh user.
      const verifiedResult = await Effect.runPromise(
        Effect.gen(function* () {
          const service = yield* AuthLifecycle.make();
          const [sent] = sentEmails;
          assert(sent !== undefined);
          return yield* service.verifyEmail({ token: sent.token });
        }).pipe(Effect.provide(context), Effect.provide(TestHooks)),
      );
      expect(verifiedResult.user.id).toBe(fresh.user.id);
    },
  );

  it.effect(
    "caps the existing-account notice per address and answers a capped sign-up as any other",
    () =>
      Effect.gen(function* () {
        seedHolder(true);
        const context = yield* Effect.promise(() =>
          makeTestContext({ antiEnumeration: true, requireEmailVerification: true }),
        );
        const notices: string[] = [];

        const answers = yield* Effect.gen(function* () {
          const service = yield* AuthLifecycle.make({
            sendExistingAccountNotice: (email) => Effect.sync(() => void notices.push(email)),
            recipientSendLimit: { max: 2, window: 60_000 },
          });
          return yield* Effect.forEach(
            Array.range(1, 3),
            () => service.signUp({ email: HELD, password: PASSWORD, name: "Probe" }),
            { concurrency: 1 },
          );
        }).pipe(Effect.provide(context), Effect.provide(TestHooks));

        expect(notices).toEqual([HELD, HELD]);
        expect(answers.map((answer) => answer.needsEmailVerification)).toEqual([true, true, true]);
      }),
  );

  it.effect("without sendExistingAccountNotice, the holder is sent nothing", () =>
    Effect.gen(function* () {
      seedHolder(true);
      const context = yield* Effect.promise(() =>
        makeTestContext({ antiEnumeration: true, requireEmailVerification: true }),
      );

      const { held } = yield* signUpFreshThenHeld({}, context);

      expect(held.needsEmailVerification).toBe(true);
      expect(sentEmails.map((sent) => sent.email)).toEqual([FRESH]);
      expect(
        Array.fromIterable(MutableHashMap.values(verifications)).map((record) => record.email),
      ).toEqual([FRESH]);
    }),
  );

  it.effect("with verification off, neither sign-up sends anything", () =>
    Effect.gen(function* () {
      seedHolder(true);
      const context = yield* Effect.promise(() => makeTestContext({ antiEnumeration: true }));
      const notices: string[] = [];

      yield* signUpFreshThenHeld(
        { sendExistingAccountNotice: (email) => Effect.sync(() => void notices.push(email)) },
        context,
      );

      expect(notices).toEqual([]);
      expect(sentEmails).toEqual([]);
      expect(MutableHashMap.size(verifications)).toBe(0);
    }),
  );

  it.effect("a failed send fails neither answer; both failures reach afterDeliveryFailure", () =>
    Effect.gen(function* () {
      seedHolder(true);
      const failures: DeliveryFailure[] = [];
      const recording = makePlugin({
        afterDeliveryFailure: Hooks.tap((failure: DeliveryFailure) =>
          Effect.sync(() => void failures.push(failure)),
        ),
      }).pipe(Layer.provide(Hooks.Default));
      const context = yield* Effect.promise(() =>
        makeTestContext(
          { antiEnumeration: true, requireEmailVerification: true },
          {
            sendEmail: () =>
              Effect.fail(new EmailVerificationError({ message: "provider down (verification)" })),
            hooks: recording,
          },
        ),
      );

      const results = yield* Effect.gen(function* () {
        const service = yield* AuthLifecycle.make({
          sendExistingAccountNotice: () =>
            Effect.fail(new AuthError({ message: "provider down (notice)" })),
        });
        const fresh = yield* service.signUp({ email: FRESH, password: PASSWORD });
        const held = yield* service.signUp({ email: HELD, password: PASSWORD });

        return { fresh, held };
      }).pipe(
        Effect.provide(context),
        Effect.provide(Layer.merge(recording, inlineDeliveryScheduler)),
      );

      expect(results.fresh.needsEmailVerification).toBe(true);
      expect(results.held.needsEmailVerification).toBe(true);
      expect(failures.map((failure) => failure.purpose).toSorted()).toEqual([
        "email-verification",
        "existing-account",
      ]);
    }),
  );
});

const sessionsOf = (userId: string) =>
  Array.fromIterable(MutableHashMap.values(sessions)).filter((session) => session.userId === userId)
    .length;

describe("AuthLifecycleService.verifyEmail on an address's first proof", () => {
  const VICTIM = "victim@example.com";
  const ATTACKER_PASSWORD = "attacker-password-123";
  const VICTIM_PASSWORD = "victim-password-123";

  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
    MutableHashMap.clear(verifications);
    sentEmails.splice(0, sentEmails.length);
  });

  it.effect("a squatter's password and sessions do not survive the victim's verification", () =>
    Effect.gen(function* () {
      const context = yield* Effect.promise(() =>
        makeTestContext({ requireEmailVerification: true }),
      );

      const outcome = yield* Effect.gen(function* () {
        const service = yield* AuthLifecycle.make();
        const manager = yield* SessionService;
        const emailPassword = yield* EmailPasswordService;

        // 1. The attacker signs up with the victim's address and a password
        //    they know; the address stays unverified. They also hold a session.
        const squat = yield* service.signUp({ email: VICTIM, password: ATTACKER_PASSWORD });
        yield* manager.createSession(squat.user.id);
        const squatterSessions = sessionsOf(squat.user.id);

        // 2. The victim signs up with their own address and password; the
        //    recovered branch answers as if it went through and re-sends a link.
        const recovered = yield* service.signUp({ email: VICTIM, password: VICTIM_PASSWORD });
        const link = sentEmails.at(-1);
        assert(link !== undefined, "the recovered sign-up re-sends a link");

        // 3. The victim follows the link and is signed into the account.
        const verified = yield* service.verifyEmail({ token: link.token });

        // 4. The attacker's password no longer signs in.
        const attackerSignIn = yield* Effect.flip(
          service.signIn({ email: VICTIM, password: ATTACKER_PASSWORD }),
        );
        const sessionsAfterVerify = sessionsOf(squat.user.id);

        // The verifier sets their own password from the session it issued.
        yield* emailPassword.setPassword(squat.user.id, VICTIM_PASSWORD);
        const victimSignIn = yield* service.signIn({ email: VICTIM, password: VICTIM_PASSWORD });

        return {
          squat,
          squatterSessions,
          recovered,
          link,
          verified,
          attackerSignIn,
          sessionsAfterVerify,
          victimSignIn,
        };
      }).pipe(Effect.provide(context), Effect.provide(TestHooks));

      expect(outcome.squatterSessions).toBe(1);
      expect(outcome.recovered.needsEmailVerification).toBe(true);
      expect(outcome.link.email).toBe(VICTIM);
      expect(outcome.verified.user.id).toBe(outcome.squat.user.id);
      expect(outcome.verified.session).toBeDefined();
      expect(outcome.attackerSignIn).toBeInstanceOf(InvalidCredentialsError);
      // Only the session the verification issued is left.
      expect(outcome.sessionsAfterVerify).toBe(1);
      expect(outcome.victimSignIn.user.id).toBe(outcome.squat.user.id);
    }),
  );

  it.effect(
    "without auto sign-in, the first proof still clears the password and revokes every session",
    () =>
      Effect.gen(function* () {
        const context = yield* Effect.promise(() => makeTestContext());
        const user: User = {
          id: "user-1",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        };
        MutableHashMap.set(users, user.id, user);
        addEmailIdentifier(user.id, VICTIM, false);
        MutableHashMap.set(passwordHashes, user.id, "squatter-hash");

        const result = yield* Effect.gen(function* () {
          const manager = yield* SessionService;
          yield* manager.createSession(user.id);
          const verification = yield* EmailVerificationService;
          const { token } = yield* verification.createVerification(user.id, VICTIM);
          const service = yield* AuthLifecycle.make({ autoSignInAfterVerification: false });
          return yield* service.verifyEmail({ token });
        }).pipe(Effect.provide(context), Effect.provide(TestHooks));

        expect(result.session).toBeUndefined();
        expect(MutableHashMap.has(passwordHashes, user.id)).toBe(false);
        expect(MutableHashMap.size(sessions)).toBe(0);
        expect(Option.map(findEmailIdentifier(VICTIM), (found) => found.verified)).toEqual(
          Option.some(true),
        );
      }),
  );

  it.effect("the first proof also removes the squatter's API keys and multi-factor enrolment", () =>
    Effect.gen(function* () {
      const context = yield* Effect.promise(() => makeTestContext());
      const user: User = {
        id: "user-1",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      addEmailIdentifier(user.id, VICTIM, false);
      const apiKeys = memoryApiKeyStore();
      const multiFactor = memoryMultiFactorStore();

      const left = yield* Effect.gen(function* () {
        yield* apiKeys.create({
          id: "squatter-key",
          start: "abcdef",
          keyHash: "squatter-key-hash",
          userId: user.id,
          enabled: true,
          metadata: {},
          createdAt: DateTime.makeUnsafe(0),
          updatedAt: DateTime.makeUnsafe(0),
        });
        yield* multiFactor.upsert({
          userId: user.id,
          secret: "JBSWY3DPEHPK3PXP",
          backupCodes: ["backup-code-hash"],
          verified: true,
          createdAt: DateTime.makeUnsafe(0),
        });
        const verification = yield* EmailVerificationService;
        const { token } = yield* verification.createVerification(user.id, VICTIM);
        const service = yield* AuthLifecycle.make();
        yield* service.verifyEmail({ token });

        return {
          apiKeys: yield* apiKeys.listByUserId(user.id),
          multiFactor: Option.getOrNull(yield* multiFactor.get(user.id)),
        };
      }).pipe(
        Effect.provideService(ApiKeyStore, apiKeys),
        Effect.provideService(MultiFactorStore, multiFactor),
        Effect.provide(context),
        Effect.provide(TestHooks),
      );

      expect(left).toEqual({ apiKeys: [], multiFactor: null });
      expect(Option.map(findEmailIdentifier(VICTIM), (found) => found.verified)).toEqual(
        Option.some(true),
      );
    }),
  );

  it.effect("verifying an address already verified leaves the password and sessions alone", () =>
    Effect.gen(function* () {
      const context = yield* Effect.promise(() => makeTestContext());
      const user: User = {
        id: "user-1",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      addEmailIdentifier(user.id, VICTIM, true);
      MutableHashMap.set(passwordHashes, user.id, "owner-hash");

      yield* Effect.gen(function* () {
        const manager = yield* SessionService;
        yield* manager.createSession(user.id);
        const verification = yield* EmailVerificationService;
        const { token } = yield* verification.createVerification(user.id, VICTIM);
        const service = yield* AuthLifecycle.make();
        const result = yield* service.verifyEmail({ token });

        expect(Option.getOrUndefined(MutableHashMap.get(passwordHashes, user.id))).toBe(
          "owner-hash",
        );
        // The session held before and the one the verification issued.
        expect(MutableHashMap.size(sessions)).toBe(2);
        expect(result.session).toBeDefined();
      }).pipe(Effect.provide(context), Effect.provide(TestHooks));
    }),
  );
});

const seed = (id: string, email: string, verified: boolean) => {
  MutableHashMap.set(users, id, {
    id,
    createdAt: DateTime.nowUnsafe(),
    updatedAt: DateTime.nowUnsafe(),
    attributes: {},
  });
  addEmailIdentifier(id, email, verified);
};

describe("AuthLifecycleService.signUp recovers the address the beforeSignUp hooks chose", () => {
  const PASSWORD = "strong-password-123";

  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
    MutableHashMap.clear(verifications);
    sentEmails.splice(0, sentEmails.length);
  });

  /** A `Hooks` layer whose `beforeSignUp` strips a `+tag` from the address. */
  const stripTagHooks = Layer.effect(
    Hooks,
    Effect.gen(function* () {
      const base = yield* Hooks;

      return {
        ...base,
        beforeSignUp: (input) =>
          Effect.succeed({ ...input, email: input.email.replace(/\+[^@]*@/, "@") }),
      } satisfies typeof Hooks.Service;
    }),
  ).pipe(Layer.provide(Hooks.Default));

  const signUp = async (email: string) => {
    const context = await makeTestContext(
      { requireEmailVerification: true },
      { hooks: stripTagHooks },
    );
    return Effect.runPromise(
      Effect.gen(function* () {
        const service = yield* AuthLifecycle.make();
        return yield* Effect.result(service.signUp({ email, password: PASSWORD }));
      }).pipe(Effect.provide(context), Effect.provide(TestHooks)),
    );
  };

  it.effect("re-issues the verification of the rewritten address's unverified holder", () =>
    Effect.gen(function* () {
      seed("user-rewritten", "alice@example.com", false);

      const result = yield* Effect.promise(() => signUp("alice+promo@example.com"));

      assert(Result.isSuccess(result));
      expect(result.success.identifier).toEqual({ type: "email", value: "alice@example.com" });
      expect(sentEmails.map((sent) => sent.email)).toEqual(["alice@example.com"]);
      expect(
        Array.fromIterable(MutableHashMap.values(verifications)).map((value) => value.userId),
      ).toEqual(["user-rewritten"]);
    }),
  );

  it.effect(
    "fails with EmailInUseError when the rewritten address is held verified, whoever holds the raw one",
    () =>
      Effect.gen(function* () {
        seed("user-raw", "alice+promo@example.com", false);
        seed("user-rewritten", "alice@example.com", true);

        const result = yield* Effect.promise(() => signUp("alice+promo@example.com"));

        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("EmailInUseError");
        expect(sentEmails).toEqual([]);
        expect(MutableHashMap.size(verifications)).toBe(0);
      }),
  );
});

describe("AuthLifecycleService.signUp never stores authority-bearing attributes", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
    MutableHashMap.clear(verifications);
    sentEmails.splice(0, sentEmails.length);
  });

  const forged = {
    role: "admin",
    tier: "gold",
    banned: false,
    banReason: "none",
    banExpires: 0,
    scimUserName: "ceo",
    scimDeactivated: false,
    scimExternalId: "idp-1",
    isAnonymous: true,
    plan: "pro",
  };

  const signUp = (testContext: Awaited<ReturnType<typeof makeTestContext>>, email: string) =>
    Effect.runPromise(
      Effect.provide(
        Effect.gen(function* () {
          const service = yield* AuthLifecycle.make();
          return yield* service.signUp({
            email,
            password: "strong-password-123",
            attributes: forged,
          });
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks)),
    );

  it.effect(
    "strips the UserService's server-only attributes, which EmailPasswordService never saw, and the ban, SCIM and anonymous keys",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() =>
          makeTestContext(
            { requireEmailVerification: true },
            { userService: { serverOnlyAttributes: ["role", "tier"] } },
          ),
        );

        const result = yield* Effect.promise(() => signUp(testContext, "fresh@example.com"));

        expect(result.user.attributes).toEqual({ plan: "pro" });
        expect(
          Option.getOrUndefined(MutableHashMap.get(users, result.user.id))?.attributes,
        ).toEqual({
          plan: "pro",
        });
      }),
  );

  it.effect("answers an address held unverified with a stand-in stripped the same way", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() =>
        makeTestContext(
          { requireEmailVerification: true },
          { userService: { serverOnlyAttributes: ["role", "tier"] } },
        ),
      );
      const holder: User = {
        id: "user-holder",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, holder.id, holder);
      addEmailIdentifier(holder.id, "held@example.com", false);

      const result = yield* Effect.promise(() => signUp(testContext, "held@example.com"));

      expect(result.user.id).not.toBe(holder.id);
      expect(result.user.attributes).toEqual({ plan: "pro" });
    }),
  );
});
