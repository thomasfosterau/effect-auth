import { expectFailTag } from "../testing/ResultAssertions.ts";
import { sha256Hex } from "../testing/Sha256.ts";
import { testCryptoLayer } from "../testing/TestCrypto.ts";
import { describe, expect, beforeEach, assert } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Result from "effect/Result";
import * as Struct from "effect/Struct";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { Digest, Kdf } from "effect/crypto";
import { Hooks, makePlugin, composePlugins } from "../Hooks.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import * as Errors from "../Errors.ts";
import { EmailPolicy } from "../Normalize.ts";
import { EmailPasswordStore, type CreateUserInput } from "./EmailPassword.ts";
import * as EmailPassword from "./EmailPassword.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "../Identifier.ts";
import { make, SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { UserStore } from "../UserStore.ts";
import { MultiAlgorithmVerifier, PasswordHasher } from "../password/Password.ts";
import * as Password from "../password/index.ts";
import * as Bcrypt from "../password/Bcrypt.ts";
import * as Scrypt from "../password/Scrypt.ts";
import type { Session, User, SessionConfig } from "../Types.ts";
import { UserService, UserServiceStore } from "../User.ts";
import {
  memoryAccountManagementStore,
  memoryApiKeyStore,
  memorySessionStore,
} from "../testing/MemoryStores.ts";
import { AccountManagementStore } from "../AccountManagementStore.ts";
import { ApiKeyStore } from "../ApiKey.ts";
import type { SessionAttributesUpdate, SessionTouch } from "../SessionStore.ts";
import { TrustedDeviceStore } from "../TrustedDevice.ts";

/**
 * The core's Argon2id hasher over a `Kdf` that derives with one round of
 * PBKDF2, so it runs on a Node.js without `crypto.argon2`: the stored PHC
 * string and `needsRehash` are the real ones.
 */
const argon2idOverStub = Effect.service(PasswordHasher).pipe(
  Effect.provide(
    Password.argon2idHasherLayer().pipe(
      Layer.provide(
        Layer.succeed(Kdf.Kdf, {
          derive: (_algorithm, secret, options) =>
            PlatformCrypto.kdf().derive(
              Kdf.pbkdf2({ hash: Digest.sha256, iterations: 1 }),
              secret,
              options,
            ),
        }),
      ),
    ),
  ),
);

const users = MutableHashMap.empty<string, User>();
const identifierRecords = MutableHashMap.empty<string, Identifier>();
const passwordHashes = MutableHashMap.empty<string, string>();
const sessions = MutableHashMap.empty<string, Session>();
/** The `identifier` each `createUser` call was given. */
const createdWith: Array<CreateUserInput["identifier"]> = [];

const identifierStore = memoryIdentifierStore(identifierRecords);

/** Seed an email identifier for a user (the old `email`/`emailVerified` fields). */
const seedEmailIdentifier = (userId: string, email: string, verified: boolean): Identifier => {
  const identifier = makeIdentifier({
    userId,
    type: "email",
    value: email,
    verified,
    now: DateTime.nowUnsafe(),
  });
  MutableHashMap.set(identifierRecords, identifier.id, identifier);
  return identifier;
};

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
  createUser: ({ name, image, attributes, identifier }: CreateUserInput) =>
    Effect.sync(() => {
      createdWith.push(identifier);
      const id = `user-${MutableHashMap.size(users) + 1}`;
      const user: User = {
        id,
        ...(name !== undefined && { name }),
        ...(image !== undefined && { image }),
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

const sessionConfig: SessionConfig = {
  sessionExpiresIn: {
    activePeriod: 1000 * 60 * 60 * 24,
    idlePeriod: 1000 * 60 * 60 * 12,
  },
};

const makeTestContext = async (
  store: typeof EmailPasswordStore.Service = emailPasswordStore,
  hasher: typeof PasswordHasher.Service = Password.pbkdf2Hasher({ iterations: 1000 }),
) => {
  const sessionManager = await Effect.runPromise(
    Effect.provide(
      make(sessionConfig),
      Context.merge(
        Context.merge(Context.make(SessionStore, sessionStore), Context.make(UserStore, userStore)),
        PlatformCrypto.context(),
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
            Context.make(EmailPasswordStore, store),
            Context.make(PasswordHasher, hasher),
          ),
          Context.merge(Context.make(IdentifierStore, identifierStore), PlatformCrypto.context()),
        ),
      ),
    ),
  );
};

describe("EmailPasswordService", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
    createdWith.length = 0;
  });

  it.effect("should sign up and create a session by default", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make();

          const result = yield* service.signUp({
            email: "Test@Example.com",
            password: "strong-password-123",
            name: "Tester",
          });

          expect(result.identifier).toEqual({ type: "email", value: "test@example.com" });
          expect(result.session).toBeDefined();

          expect(result.session?.userId).toBe(result.user.id);

          // The claimed email identifier belongs to the new user and starts unverified.
          const stored = globalThis.Array.from(MutableHashMap.values(identifierRecords)).find(
            (identifier) => identifier.type === "email" && identifier.value === "test@example.com",
          );
          expect(stored?.userId).toBe(result.user.id);
          expect(stored?.verified).toBe(false);
          // The store was handed the address to create the user with.
          expect(createdWith).toEqual([
            { type: "email", value: "test@example.com", verified: false },
          ]);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect(
    "stores an internationalised address in normalised form, so its other spellings sign in",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        const result = yield* Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          // A decomposed "a" + combining diaeresis in the domain, a precomposed one in the local part.
          const signedUp = yield* service.signUp({
            email: "J\u00e4ger@Exa\u0308mple.COM",
            password: "strong-password-123",
          });
          const signedIn = yield* service.signIn({
            email: "ja\u0308ger@xn--exmple-cua.com",
            password: "strong-password-123",
          });

          return { signedUp, signedIn };
        }).pipe(Effect.provide(testContext), Effect.provide(Hooks.Default));

        expect(result.signedUp.identifier).toEqual({
          type: "email",
          value: "j\u00e4ger@xn--exmple-cua.com",
        });
        expect(result.signedIn.user.id).toBe(result.signedUp.user.id);
      }),
  );

  it.effect(
    "fails with EmailInUseError when the store's writer returns the existing owner, and leaves the owner untouched",
    () =>
      Effect.gen(function* () {
        // A writer that upserts on the address. The owner's row lands between the
        // sign-up's pre-check and its insert, so the upsert returns the owner and
        // reports that it inserted nothing.
        const owner: User = {
          id: "owner",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        };
        const upsertingStore: typeof EmailPasswordStore.Service = {
          ...emailPasswordStore,
          createUser: () =>
            Effect.sync(() => {
              MutableHashMap.set(users, owner.id, owner);
              seedEmailIdentifier(owner.id, "owner@example.com", false);
              MutableHashMap.set(passwordHashes, owner.id, "owner-hash");
              return { user: owner, created: false };
            }),
        };
        const testContext = yield* Effect.promise(() => makeTestContext(upsertingStore));

        const result = yield* Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          return yield* Effect.result(
            service.signUp({ email: "owner@example.com", password: "attacker-password-123" }),
          );
        }).pipe(Effect.provide(testContext), Effect.provide(Hooks.Default));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("EmailInUseError");
        // No password, session or second identifier landed on the owner.
        expect(Option.getOrUndefined(MutableHashMap.get(passwordHashes, owner.id))).toBe(
          "owner-hash",
        );
        expect(MutableHashMap.size(sessions)).toBe(0);
        expect(
          globalThis.Array.from(MutableHashMap.values(identifierRecords)).map(
            ({ userId, verified }) => ({
              userId,
              verified,
            }),
          ),
        ).toEqual([{ userId: owner.id, verified: false }]);
      }),
  );

  it.effect("refuses an address with a second @ at sign-up and sign-in, before any lookup", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const email = "victim@acme.test@evil.example";
      const failures = yield* Effect.gen(function* () {
        const service = yield* EmailPassword.make();
        const signUp = yield* Effect.flip(service.signUp({ email, password: "a-strong-password" }));
        const signIn = yield* Effect.flip(service.signIn({ email, password: "a-strong-password" }));

        return [signUp, signIn];
      }).pipe(Effect.provide(testContext), Effect.provide(Hooks.Default));
      const refusal = { _tag: "InvalidInputError", message: "Email must contain exactly one '@'" };
      expect(failures).toMatchObject([refusal, refusal]);
      expect(MutableHashMap.size(users)).toBe(0);
    }),
  );

  it.effect(
    "under the strict policy, refuses an address it would otherwise rewrite and keeps one it accepts",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const [refused, accepted] = yield* Effect.gen(function* () {
          const service = yield* EmailPassword.make();

          return [
            yield* Effect.flip(
              service.signUp({ email: "Ada@Example.com", password: "a-strong-password" }),
            ),
            yield* service.signUp({ email: "ada+work@example.com", password: "a-strong-password" }),
          ] as const;
        }).pipe(
          Effect.provide(testContext),
          Effect.provide(Hooks.Default),
          Effect.provideService(EmailPolicy, "strict"),
        );
        expect(refused).toMatchObject({ _tag: "InvalidInputError", field: "email" });
        expect(accepted.identifier).toEqual({ type: "email", value: "ada+work@example.com" });
        expect(MutableHashMap.size(users)).toBe(1);
      }),
  );

  it.effect("should sign in an existing user", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const hashResult = yield* hasher.hash("sign-in-password");

      const user: User = {
        id: "user-existing",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };

      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "existing@example.com", true);
      MutableHashMap.set(passwordHashes, user.id, hashResult.hash);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make({
            requireEmailVerification: true,
          });
          return yield* service.signIn({
            email: "existing@example.com",
            password: "sign-in-password",
          });
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result.user.id).toBe(user.id);
      expect(result.session).toBeDefined();
    }),
  );

  it.effect("should reject invalid credentials", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const hashResult = yield* hasher.hash("correct-password");

      const user: User = {
        id: "user-invalid-cred",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };

      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "invalid@example.com", true);
      MutableHashMap.set(passwordHashes, user.id, hashResult.hash);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          return yield* Effect.result(
            service.signIn({
              email: "invalid@example.com",
              password: "wrong-password",
            }),
          );
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("InvalidCredentialsError");
    }),
  );

  it.effect("should block sign-in for unverified email when required", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const hashResult = yield* hasher.hash("password-123-strong");

      const user: User = {
        id: "user-unverified",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };

      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "unverified@example.com", false);
      MutableHashMap.set(passwordHashes, user.id, hashResult.hash);

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make({
            requireEmailVerification: true,
          });
          return yield* Effect.result(
            service.signIn({
              email: "unverified@example.com",
              password: "password-123-strong",
            }),
          );
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("EmailNotVerifiedError");
    }),
  );
});

describe("EmailPasswordService.changePassword revokes sessions and trusted devices", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
  });

  const credentials = { email: "ada@example.com", password: "old-password-123" };

  const changeWith = async (revokeOtherSessions?: boolean) => {
    const revokedDevices: string[] = [];
    const devices: typeof TrustedDeviceStore.Service = {
      upsert: (record) => Effect.succeed(record),
      getByTokenHash: () => Effect.succeedNone,
      delete: () => Effect.void,
      deleteByUserId: (userId) => Effect.sync(() => void revokedDevices.push(userId)),
    };
    // Each store records the users whose rows it was asked to delete.
    const revokedKeys: string[] = [];
    const revokedTokens: string[] = [];
    const context = Context.add(await makeTestContext(), TrustedDeviceStore, devices).pipe(
      Context.add(ApiKeyStore, {
        ...memoryApiKeyStore(),
        deleteByUserId: (userId) => Effect.sync(() => void revokedKeys.push(userId)),
      }),
      Context.add(AccountManagementStore, {
        ...memoryAccountManagementStore(),
        deleteByUserId: (userId) => Effect.sync(() => void revokedTokens.push(userId)),
      }),
    );
    const remaining = await Effect.runPromise(
      Effect.gen(function* () {
        const service = yield* EmailPassword.make();
        const sessionService = yield* SessionService;
        const current = yield* service.signUp(credentials);
        const other = yield* service.signIn(credentials);
        assert(current.session !== undefined && other.session !== undefined);
        yield* service.changePassword({
          userId: current.user.id,
          currentPassword: credentials.password,
          newPassword: "new-password-456",
          currentSessionId: current.session.id,
          ...(revokeOtherSessions !== undefined && { revokeOtherSessions }),
        });
        const left = yield* sessionService.listSessions(current.user.id);

        return {
          userId: current.user.id,
          current: current.session.id,
          ids: left.map((session) => session.id),
        };
      }).pipe(Effect.provide(context), Effect.provide(Hooks.Default)),
    );
    return { ...remaining, revokedDevices, revokedKeys, revokedTokens };
  };

  it.effect("by default keeps only the current session and revokes every trusted device", () =>
    Effect.gen(function* () {
      const { userId, current, ids, revokedDevices } = yield* Effect.promise(() => changeWith());
      expect(ids).toEqual([current]);
      expect(revokedDevices).toEqual([userId]);
    }),
  );

  it.effect("with revokeOtherSessions: false keeps both", () =>
    Effect.gen(function* () {
      const { ids, revokedDevices } = yield* Effect.promise(() => changeWith(false));
      expect(ids).toHaveLength(2);
      expect(revokedDevices).toEqual([]);
    }),
  );

  it.effect(
    "revokes API keys and pending email-change tokens whatever revokeOtherSessions says",
    () =>
      Effect.gen(function* () {
        const { userId, revokedKeys, revokedTokens } = yield* Effect.promise(() =>
          changeWith(false),
        );
        expect(revokedKeys).toEqual([userId]);
        expect(revokedTokens).toEqual([userId]);
      }),
  );
});

/** A plugin that records each new password it sees and refuses `refuse`. */
const guard = (seen: Array<string>, refuse: string) => {
  const check = <A extends { readonly userId: string; readonly newPassword: string }>(args: A) =>
    Effect.sync(() => void seen.push(`${args.userId}:${args.newPassword}`)).pipe(
      Effect.andThen(
        args.newPassword === refuse
          ? Effect.fail(new Errors.PwnedPasswordError({ message: "breached" }))
          : Effect.succeed(args),
      ),
    );
  return composePlugins([
    makePlugin({ beforeChangePassword: check, beforeSetPassword: check }),
  ]).pipe(Layer.provide(Hooks.Default));
};

const run = <A, E>(
  hooks: Layer.Layer<Hooks>,
  transform: (service: typeof EmailPassword.EmailPasswordService.Service) => Effect.Effect<A, E>,
) =>
  Effect.flatMap(
    Effect.promise(() => makeTestContext()),
    (context) =>
      Effect.gen(function* () {
        return yield* transform(yield* EmailPassword.make());
      }).pipe(Effect.provide(context)),
  ).pipe(Effect.provide(hooks));

describe("EmailPasswordService — change and set password hooks and legacy hashes", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
  });

  const credentials = { email: "ada@example.com", password: "old-password-123" };
  const NEW = "new-password-456";

  it.effect("changePassword runs beforeChangePassword after the current password verifies", () =>
    Effect.gen(function* () {
      const seen: Array<string> = [];
      const outcome = yield* run(guard(seen, NEW), (service) =>
        Effect.gen(function* () {
          const { user } = yield* service.signUp(credentials);
          const wrong = yield* Effect.flip(
            service.changePassword({
              userId: user.id,
              currentPassword: "nope",
              newPassword: NEW,
            }),
          );
          const refused = yield* Effect.flip(
            service.changePassword({
              userId: user.id,
              currentPassword: credentials.password,
              newPassword: NEW,
            }),
          );

          return { userId: user.id, wrong, refused };
        }),
      );
      expect(outcome.wrong).toBeInstanceOf(Errors.InvalidCredentialsError);
      expect(outcome.refused).toBeInstanceOf(Errors.PwnedPasswordError);
      // The wrong current password never reached the hook.
      expect(seen).toEqual([`${outcome.userId}:${NEW}`]);
      // The refused password was not stored: the old one still signs in.
      yield* run(Hooks.Default, (service) => service.signIn(credentials));
    }),
  );

  it.effect("setPassword runs beforeSetPassword, and a refusal stores nothing", () =>
    Effect.gen(function* () {
      const seen: Array<string> = [];
      const userId = "no-password-user";
      const refused = yield* run(guard(seen, NEW), (service) =>
        Effect.flip(service.setPassword(userId, NEW)),
      );
      expect(refused).toBeInstanceOf(Errors.PwnedPasswordError);
      expect(seen).toEqual([`${userId}:${NEW}`]);
      expect(Option.isNone(MutableHashMap.get(passwordHashes, userId))).toBe(true);

      yield* run(guard(seen, NEW), (service) => service.setPassword(userId, "fine-password-789"));
      expect(Option.isSome(MutableHashMap.get(passwordHashes, userId))).toBe(true);
    }),
  );

  it.effect(
    "signIn fires afterPasswordVerified only for a correct password, before any session",
    () =>
      Effect.gen(function* () {
        const seen: Array<string> = [];
        const refuseAll = composePlugins([
          makePlugin({
            afterPasswordVerified: (args) =>
              Effect.sync(() => void seen.push(`${args.method}:${args.password}`)).pipe(
                Effect.andThen(Effect.fail(new Errors.PwnedPasswordError({ message: "breached" }))),
              ),
          }),
        ]).pipe(Layer.provide(Hooks.Default));
        yield* run(Hooks.Default, (service) => service.signUp(credentials));
        MutableHashMap.clear(sessions);
        const outcome = yield* run(refuseAll, (service) =>
          Effect.gen(function* () {
            const wrong = yield* Effect.flip(
              service.signIn({ email: credentials.email, password: "not-the-password" }),
            );
            const refused = yield* Effect.flip(service.signIn(credentials));

            return { wrong, refused };
          }),
        );
        expect(outcome.wrong).toBeInstanceOf(Errors.InvalidCredentialsError);
        expect(outcome.refused).toBeInstanceOf(Errors.PwnedPasswordError);
        // The wrong password never reached the hook, and the refusal issued no session.
        expect(seen).toEqual([`email-password:${credentials.password}`]);
        expect(MutableHashMap.size(sessions)).toBe(0);
      }),
  );

  it.effect(
    "changePassword verifies a hash written by a previous hasher through MultiAlgorithmVerifier",
    () =>
      Effect.gen(function* () {
        const legacy = Password.pbkdf2Hasher({ iterations: 1000 });
        const current = Scrypt.scryptHasher({ cost: 16384 });
        const userId = "legacy-user";
        MutableHashMap.set(passwordHashes, userId, (yield* legacy.hash(credentials.password)).hash);
        const context = Context.add(
          Context.add(yield* Effect.promise(() => makeTestContext()), PasswordHasher, current),
          MultiAlgorithmVerifier,
          Password.multiAlgorithmVerifier([legacy, current]),
        );
        yield* Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          yield* service.changePassword({
            userId,
            currentPassword: credentials.password,
            newPassword: NEW,
          });
        }).pipe(Effect.provide(context), Effect.provide(Hooks.Default));
        const stored = MutableHashMap.get(passwordHashes, userId);
        assert(Option.isSome(stored), "the new hash is stored");
        expect(yield* current.verify(NEW, stored.value)).toBe(true);
      }),
  );
});

/** The session as if it had been created `ms` earlier. */
const aged = (session: Session, ms: number): Session => ({
  ...session,
  createdAt: DateTime.subtract(session.createdAt, { milliseconds: ms }),
});

describe("EmailPasswordService.changePassword for an account without a password", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
  });

  const credentials = { email: "ada@example.com", password: "old-password-123" };
  const NEW = "new-password-456";
  const MINUTE = 60 * 1000;

  /** Signs up, signs in a second time, then drops the password as the first proof of the address does. */
  const passwordless = (service: typeof EmailPassword.EmailPasswordService.Service) =>
    Effect.gen(function* () {
      const current = yield* service.signUp(credentials);
      const other = yield* service.signIn(credentials);
      assert(current.session !== undefined && other.session !== undefined);
      yield* service.clearPassword(current.user.id);

      return { userId: current.user.id, session: current.session };
    });

  it.effect(
    "sets the password on a fresh session through beforeSetPassword, and revokes the other sessions",
    () =>
      Effect.gen(function* () {
        const seen: Array<string> = [];
        const outcome = yield* run(guard(seen, "refused-password"), (service) =>
          Effect.gen(function* () {
            const { userId, session } = yield* passwordless(service);
            yield* service.changePassword({
              userId,
              newPassword: NEW,
              session,
              currentSessionId: session.id,
            });

            return { userId, kept: session.id };
          }),
        );
        expect(seen).toEqual([`${outcome.userId}:${NEW}`]);
        const left = Array.filter(
          Array.fromIterable(MutableHashMap.values(sessions)),
          (value) => value.userId === outcome.userId,
        );
        expect(left.map((state) => state.id)).toEqual([outcome.kept]);
        yield* run(Hooks.Default, (service) =>
          service.signIn({ email: credentials.email, password: NEW }),
        );
      }),
  );

  it.each([
    ["no session", (): Option.Option<Session> => Option.none()],
    [
      "a session older than reauthenticationMaxAge",
      (state: Session) => Option.some(aged(state, 6 * MINUTE)),
    ],
    [
      "another user's session",
      (state: Session) => Option.some({ ...state, userId: "someone-else" }),
    ],
    [
      "an impersonation session",
      (state: Session) =>
        Option.some({ ...state, attributes: { ...state.attributes, impersonatedBy: "admin-1" } }),
    ],
    [
      "a fresh machine session (a device grant's)",
      (state: Session) =>
        Option.some({ ...state, attributes: { ...state.attributes, credentialClass: "machine" } }),
    ],
  ])("refuses %s and stores nothing", async (_label, proofFrom) => {
    const seen: Array<string> = [];
    const outcome = await Effect.runPromise(
      run(guard(seen, "refused-password"), (service) =>
        Effect.gen(function* () {
          const { userId, session } = yield* passwordless(service);
          const proof = proofFrom(session);
          const failure = yield* Effect.flip(
            service.changePassword({
              userId,
              newPassword: NEW,
              ...(Option.isSome(proof) && { session: proof.value }),
            }),
          );

          return { userId, failure };
        }),
      ),
    );
    expect(outcome.failure).toBeInstanceOf(Errors.ReauthenticationRequiredError);
    expect(seen).toEqual([]);
    expect(Option.isNone(MutableHashMap.get(passwordHashes, outcome.userId))).toBe(true);
  });

  it("honours a configured reauthenticationMaxAge", async () => {
    const outcome = await Effect.runPromise(
      Effect.gen(function* () {
        const service = yield* EmailPassword.make({ reauthenticationMaxAge: 10 * MINUTE });
        const { userId, session } = yield* passwordless(service);
        yield* service.changePassword({
          userId,
          newPassword: NEW,
          session: aged(session, 6 * MINUTE),
        });
        return yield* Effect.flip(
          service.changePassword({ userId, newPassword: NEW, session: aged(session, 11 * MINUTE) }),
        );
      }).pipe(Effect.provide(await makeTestContext()), Effect.provide(Hooks.Default)),
    );
    // The first call set a password, so the second needs the current one.
    expect(outcome).toBeInstanceOf(Errors.ReauthenticationRequiredError);
  });

  it.effect("still requires the current password once one is set, however fresh the session", () =>
    Effect.gen(function* () {
      const seen: Array<string> = [];
      const error = yield* run(guard(seen, "refused-password"), (service) =>
        Effect.gen(function* () {
          const { user, session } = yield* service.signUp(credentials);
          assert(session !== undefined);
          return yield* Effect.flip(
            service.changePassword({ userId: user.id, newPassword: NEW, session }),
          );
        }),
      );
      expect(error).toBeInstanceOf(Errors.ReauthenticationRequiredError);
      expect(seen).toEqual([]);
      yield* run(Hooks.Default, (service) => service.signIn(credentials));
    }),
  );

  it.effect("rejects a current password when the account has none", () =>
    Effect.gen(function* () {
      const error = yield* run(Hooks.Default, (service) =>
        Effect.gen(function* () {
          const { userId, session } = yield* passwordless(service);
          return yield* Effect.flip(
            service.changePassword({
              userId,
              currentPassword: "guess",
              newPassword: NEW,
              session,
            }),
          );
        }),
      );
      expect(error).toBeInstanceOf(Errors.InvalidCredentialsError);
    }),
  );
});

describe("EmailPasswordService constant-work sign-in", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
  });

  it.effect("calls passwordHasher.verify even when the email does not exist", () =>
    Effect.gen(function* () {
      let verifyCalls = 0;
      const realHasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const spyHasher: typeof PasswordHasher.Service = {
        algorithm: realHasher.algorithm,
        hash: (password) => realHasher.hash(password),
        verify: (password, hash) => {
          verifyCalls++;
          return realHasher.verify(password, hash);
        },
      };

      const sessionManager = yield* Effect.provide(
        make({ sessionExpiresIn: { activePeriod: 86400000, idlePeriod: 43200000 } }),
        Context.merge(
          Context.merge(
            Context.make(SessionStore, sessionStore),
            Context.make(UserStore, userStore),
          ),
          PlatformCrypto.context(),
        ),
      ).pipe(Effect.provide(Hooks.Default));

      const ctx = Context.merge(
        Context.make(SessionService, sessionManager),
        Context.merge(
          Context.merge(
            Context.make(EmailPasswordStore, emailPasswordStore),
            Context.make(PasswordHasher, spyHasher),
          ),
          Context.merge(
            Context.merge(
              Context.make(UserStore, userStore),
              Context.make(IdentifierStore, identifierStore),
            ),
            PlatformCrypto.context(),
          ),
        ),
      );

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          return yield* Effect.result(
            service.signIn({ email: "ghost@example.com", password: "any-password" }),
          );
        }),
        ctx,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      expect(verifyCalls).toBeGreaterThanOrEqual(1);
    }),
  );

  it.effect("calls passwordHasher.verify even when the user has no password hash", () =>
    Effect.gen(function* () {
      let verifyCalls = 0;
      const realHasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const spyHasher: typeof PasswordHasher.Service = {
        algorithm: realHasher.algorithm,
        hash: (password) => realHasher.hash(password),
        verify: (password, hash) => {
          verifyCalls++;
          return realHasher.verify(password, hash);
        },
      };

      const user: User = {
        id: "user-nohash",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "nohash@example.com", true);
      // Intentionally no password hash stored for this user.

      const sessionManager = yield* Effect.provide(
        make({ sessionExpiresIn: { activePeriod: 86400000, idlePeriod: 43200000 } }),
        Context.merge(
          Context.merge(
            Context.make(SessionStore, sessionStore),
            Context.make(UserStore, userStore),
          ),
          PlatformCrypto.context(),
        ),
      ).pipe(Effect.provide(Hooks.Default));

      const ctx = Context.merge(
        Context.make(SessionService, sessionManager),
        Context.merge(
          Context.merge(
            Context.make(EmailPasswordStore, emailPasswordStore),
            Context.make(PasswordHasher, spyHasher),
          ),
          Context.merge(
            Context.merge(
              Context.make(UserStore, userStore),
              Context.make(IdentifierStore, identifierStore),
            ),
            PlatformCrypto.context(),
          ),
        ),
      );

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          return yield* Effect.result(
            service.signIn({ email: "nohash@example.com", password: "any-password" }),
          );
        }),
        ctx,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      expect(verifyCalls).toBeGreaterThanOrEqual(1);
    }),
  );
});

describe("EmailPasswordService second-factor gate", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
  });

  it.effect(
    "returns a second-factor challenge instead of a session when the gate requires it",
    () =>
      Effect.gen(function* () {
        const { SecondFactorGate } = yield* Effect.promise(() => import("./EmailPassword.ts"));
        const testContext = yield* Effect.promise(() => makeTestContext());

        const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const hashResult = yield* hasher.hash("gate-password");

        const user: User = {
          id: "user-gated",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        };
        MutableHashMap.set(users, user.id, user);
        seedEmailIdentifier(user.id, "gated@example.com", true);
        MutableHashMap.set(passwordHashes, user.id, hashResult.hash);

        const gate = {
          required: (candidate: User) => Effect.succeed(candidate.id === user.id),
          begin: () =>
            Effect.succeed({
              token: "pending-token",
              expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
            }),
        };

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailPassword.make();
            return yield* service.signIn({ email: "gated@example.com", password: "gate-password" });
          }),
          Context.merge(testContext, Context.make(SecondFactorGate, gate)),
        ).pipe(Effect.provide(Hooks.Default));

        expect(result.session).toBeUndefined();
        expect(result.secondFactor).toEqual({
          token: "pending-token",
          expiresAt: expect.any(Object),
        });
        // No session may be created until the second factor is redeemed.
        expect(MutableHashMap.size(sessions)).toBe(0);
      }),
  );

  it.effect(
    "honours a gate provided to the service's layer but absent from the request context",
    () =>
      Effect.gen(function* () {
        const { SecondFactorGate } = yield* Effect.promise(() => import("./EmailPassword.ts"));
        const testContext = yield* Effect.promise(() => makeTestContext());

        const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const hashResult = yield* hasher.hash("built-gate-password");

        const user: User = {
          id: "user-built-gate",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        };
        MutableHashMap.set(users, user.id, user);
        seedEmailIdentifier(user.id, "built-gate@example.com", true);
        MutableHashMap.set(passwordHashes, user.id, hashResult.hash);

        const gate = {
          required: () => Effect.succeed(true),
          begin: () => Effect.succeed({ token: "built-gate", expiresAt: DateTime.makeUnsafe(0) }),
        };

        // `Layer.provide(gate)`: the gate is in context only while the layer is built.
        const result = yield* Effect.gen(function* () {
          const service = yield* EmailPassword.make().pipe(
            Effect.provideService(SecondFactorGate, gate),
          );
          return yield* service.signIn({
            email: "built-gate@example.com",
            password: "built-gate-password",
          });
        }).pipe(Effect.provide(testContext), Effect.provide(Hooks.Default));

        expect(result.session).toBeUndefined();
        expect(result.secondFactor).toEqual({
          token: "built-gate",
          expiresAt: DateTime.makeUnsafe(0),
        });
        expect(MutableHashMap.size(sessions)).toBe(0);
      }),
  );

  it.effect("creates a session normally when the gate does not require a second factor", () =>
    Effect.gen(function* () {
      const { SecondFactorGate } = yield* Effect.promise(() => import("./EmailPassword.ts"));
      const testContext = yield* Effect.promise(() => makeTestContext());

      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const hashResult = yield* hasher.hash("no-gate-password");

      const user: User = {
        id: "user-ungated",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "ungated@example.com", true);
      MutableHashMap.set(passwordHashes, user.id, hashResult.hash);

      const gate = {
        required: () => Effect.succeed(false),
        begin: () =>
          Effect.succeed({
            token: "unused",
            expiresAt: DateTime.add(DateTime.nowUnsafe(), { milliseconds: 60_000 }),
          }),
      };

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          return yield* service.signIn({
            email: "ungated@example.com",
            password: "no-gate-password",
          });
        }),
        Context.merge(testContext, Context.make(SecondFactorGate, gate)),
      ).pipe(Effect.provide(Hooks.Default));

      expect(result.secondFactor).toBeUndefined();
      expect(result.session).toBeDefined();
    }),
  );
});

describe("EmailPasswordService — migration and security hardening", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
  });

  // Both counts are low on purpose: the test is about the rehash-on-sign-in
  // path, not the KDF cost, and a real 600,000-iteration derivation made it
  // race the 5 s test timeout under host load. The production default
  // is pinned, without running the KDF, in password/Pbkdf2Defaults.test.ts.
  const OLD_PBKDF2_ITERATIONS = 1000;
  const CURRENT_PBKDF2_ITERATIONS = 2000;

  /** Build an old-style PBKDF2 hash (fewer iterations than the hasher under test, 64-byte key). */
  const makeOldPbkdf2Hash = async (password: string): Promise<string> => {
    const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
    const keyMaterial = await globalThis.crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"],
    );
    const bits = await globalThis.crypto.subtle.deriveBits(
      { name: "PBKDF2", salt, iterations: OLD_PBKDF2_ITERATIONS, hash: "SHA-256" },
      keyMaterial,
      64 * 8,
    );
    const key = Buffer.from(bits);
    return `pbkdf2-sha256$${OLD_PBKDF2_ITERATIONS}$${Buffer.from(salt).toString("hex")}$${key.toString("hex")}`;
  };

  it.effect("verifies an old PBKDF2 hash and rehashes it to current params on sign-in", () =>
    Effect.gen(function* () {
      // A configured count above the old one, so the stored hash is outdated and
      // the upgrade must land on this configured count, not on the old one.
      const testContext = Context.merge(
        yield* Effect.promise(() => makeTestContext()),
        Context.make(
          PasswordHasher,
          Password.pbkdf2Hasher({ iterations: CURRENT_PBKDF2_ITERATIONS }),
        ),
      );

      // Seed user with an old-style hash (fewer iterations, larger key).
      const oldHash = yield* Effect.promise(() => makeOldPbkdf2Hash("migration-password"));
      const user: User = {
        id: "user-migration",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "migration@example.com", true);
      MutableHashMap.set(passwordHashes, user.id, oldHash);

      // Use the current PBKDF2 hasher — it detects the outdated hash via needsRehash.
      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          return yield* service.signIn({
            email: "migration@example.com",
            password: "migration-password",
          });
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result.user.id).toBe(user.id);
      expect(result.session).toBeDefined();

      // The stored hash must have been silently upgraded to the current params.
      const updatedHash = Option.getOrUndefined(MutableHashMap.get(passwordHashes, user.id));
      assert(updatedHash !== undefined, "the user has a password hash");
      expect(updatedHash).not.toBe(oldHash);
      expect(updatedHash.startsWith(`pbkdf2-sha256$${CURRENT_PBKDF2_ITERATIONS}$`)).toBe(true);
      // ...including the current 32-byte key, not the seed's 64-byte one.
      const key = updatedHash.split("$")[3];
      assert(key !== undefined, "the hash encodes a key");
      expect(Buffer.from(key, "hex").length).toBe(32);
    }),
  );

  it.effect("peppers an unpeppered hash on sign-in once the pepper is turned on", () =>
    Effect.gen(function* () {
      const plain = Password.pbkdf2Hasher({ iterations: OLD_PBKDF2_ITERATIONS });
      const peppered = yield* Effect.provide(Password.pepperedHasher(plain), testCryptoLayer);
      const testContext = Context.merge(
        yield* Effect.promise(() => makeTestContext()),
        Context.make(PasswordHasher, peppered),
      );
      const oldHash = (yield* plain.hash("pepper-password")).hash;
      const user: User = {
        id: "user-pepper",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "pepper@example.com", true);
      MutableHashMap.set(passwordHashes, user.id, oldHash);

      const signIn = (password: string) =>
        Effect.exit(
          Effect.provide(
            Effect.gen(function* () {
              const service = yield* EmailPassword.make();
              return yield* service.signIn({ email: "pepper@example.com", password });
            }),
            testContext,
          ).pipe(Effect.provide(Hooks.Default)),
        );

      expect(Exit.isSuccess(yield* signIn("pepper-password"))).toBe(true);
      const updatedHash = Option.getOrUndefined(MutableHashMap.get(passwordHashes, user.id));
      assert(updatedHash !== undefined, "the user has a password hash");
      expect(updatedHash.startsWith(`$${Password.PEPPERED_ALGORITHM}$`)).toBe(true);
      expect(Exit.isSuccess(yield* signIn("pepper-password"))).toBe(true);
      expectFailTag(yield* signIn("wrong-password"), "InvalidCredentialsError");
    }),
  );

  it.effect(
    "signs in with old PBKDF2 hash after switching default hasher to scrypt via MultiAlgorithmVerifier",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        const oldHash = yield* Effect.promise(() => makeOldPbkdf2Hash("switch-password"));
        const user: User = {
          id: "user-switch",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        };
        MutableHashMap.set(users, user.id, user);
        seedEmailIdentifier(user.id, "switch@example.com", true);
        MutableHashMap.set(passwordHashes, user.id, oldHash);

        const scryptHasher = Scrypt.scryptHasher({ cost: 1024 });
        const verifier = Password.multiAlgorithmVerifier([
          Password.pbkdf2Hasher({ iterations: 1000 }),
          scryptHasher,
        ]);

        // testContext has PBKDF2 as PasswordHasher; override with scrypt + add verifier.
        // Context.merge(a, b) → b wins on conflict, so place the overrides second.
        const ctx = Context.merge(
          Context.merge(testContext, Context.make(PasswordHasher, scryptHasher)),
          Context.make(MultiAlgorithmVerifier, verifier),
        );

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailPassword.make();
            return yield* service.signIn({
              email: "switch@example.com",
              password: "switch-password",
            });
          }),
          ctx,
        ).pipe(Effect.provide(Hooks.Default));

        expect(result.user.id).toBe(user.id);
        expect(result.session).toBeDefined();

        // Hash must have been rehashed to scrypt by the active hasher.
        const updatedHash = Option.getOrUndefined(MutableHashMap.get(passwordHashes, user.id));
        assert(updatedHash !== undefined, "the user has a password hash");
        expect(updatedHash.startsWith("scrypt$")).toBe(true);
      }),
  );

  it.effect("signs in with an imported bcrypt hash and stores an Argon2id hash afterwards", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const user: User = {
        id: "user-bcrypt",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "bcrypt@example.com", true);
      const imported = "$2b$04$EGdrhbKUv8Oc9vGiXX0HQOxSg445d458Muh7DAHskb6QbtCvdxcie";
      MutableHashMap.set(passwordHashes, user.id, imported);

      const argon2id = yield* argon2idOverStub;
      const ctx = Context.merge(
        Context.merge(testContext, Context.make(PasswordHasher, argon2id)),
        Context.make(
          MultiAlgorithmVerifier,
          Password.multiAlgorithmVerifier([argon2id, ...Bcrypt.bcryptHashers()]),
        ),
      );
      const signIn = (password: string) =>
        Effect.exit(
          Effect.gen(function* () {
            const service = yield* EmailPassword.make();
            return yield* service.signIn({ email: "bcrypt@example.com", password });
          }).pipe(Effect.provide(ctx), Effect.provide(Hooks.Default)),
        );
      const storedHash = () => Option.getOrUndefined(MutableHashMap.get(passwordHashes, user.id));

      expectFailTag(yield* signIn("wrong-password"), "InvalidCredentialsError");
      expect(storedHash()).toBe(imported);

      expect(Exit.isSuccess(yield* signIn("correctbatteryhorsestapler"))).toBe(true);
      expect(storedHash()).toMatch(/^\$argon2id\$/);
      expect(Exit.isSuccess(yield* signIn("correctbatteryhorsestapler"))).toBe(true);
    }),
  );

  it.effect(
    "returns InvalidCredentialsError (not a defect) when hash format is malformed on sign-in",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());

        const user: User = {
          id: "user-malformed",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        };
        MutableHashMap.set(users, user.id, user);
        seedEmailIdentifier(user.id, "malformed@example.com", true);
        // Malformed hash: non-numeric iteration count — would previously cause a RangeError defect.
        MutableHashMap.set(passwordHashes, user.id, "pbkdf2-sha256$notanumber$aabbcc$ddeeff");

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailPassword.make();
            return yield* Effect.result(
              service.signIn({ email: "malformed@example.com", password: "any-password" }),
            );
          }),
          testContext,
        ).pipe(Effect.provide(Hooks.Default));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("InvalidCredentialsError");
      }),
  );

  it.effect(
    "returns InvalidCredentialsError (not defect) for an excessively long password on sign-in",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
        const hashResult = yield* hasher.hash("real-password");

        const user: User = {
          id: "user-long-pw",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        };
        MutableHashMap.set(users, user.id, user);
        seedEmailIdentifier(user.id, "longpw@example.com", true);
        MutableHashMap.set(passwordHashes, user.id, hashResult.hash);

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailPassword.make();
            return yield* Effect.result(
              service.signIn({
                email: "longpw@example.com",
                // 2000 'a' chars — well over MAX_PASSWORD_BYTES (1024)
                password: "a".repeat(2000),
              }),
            );
          }),
          testContext,
        ).pipe(Effect.provide(Hooks.Default));

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("InvalidCredentialsError");
      }),
  );
});

describe("EmailPasswordService - dangling session protection", () => {
  // Shared in-memory stores for these tests.
  const localUsers = MutableHashMap.empty<string, User>();
  const localIdentifierRecords = MutableHashMap.empty<string, Identifier>();
  const localPasswordHashes = MutableHashMap.empty<string, string>();
  const localSessions = MutableHashMap.empty<string, Session>();

  const localIdentifierStore = memoryIdentifierStore(localIdentifierRecords);

  const localSessionStore = {
    create: (session: Session) =>
      Effect.sync(() => {
        MutableHashMap.set(localSessions, session.id, session);
        return session;
      }),
    get: (sessionId: string) => Effect.sync(() => MutableHashMap.get(localSessions, sessionId)),
    update: (session: Session) =>
      Effect.sync(() => {
        MutableHashMap.set(localSessions, session.id, session);
        return session;
      }),
    setAttributes: (sessionId: string, update: SessionAttributesUpdate) =>
      memorySessionStore(localSessions).setAttributes(sessionId, update),
    touch: (sessionId: string, touch: SessionTouch) =>
      memorySessionStore(localSessions).touch(sessionId, touch),
    delete: (sessionId: string) =>
      Effect.sync(() => {
        MutableHashMap.remove(localSessions, sessionId);
      }),
    deleteByUserId: (userId: string) =>
      Effect.sync(() => {
        MutableHashMap.forEach(localSessions, (session, id) => {
          if (session.userId === userId) MutableHashMap.remove(localSessions, id);
        });
      }),
    listByUserId: (userId: string) =>
      Effect.sync(() =>
        globalThis.Array.from(MutableHashMap.values(localSessions)).filter(
          (state) => state.userId === userId,
        ),
      ),
  };

  const localUserStore = {
    get: (userId: string) => Effect.sync(() => MutableHashMap.get(localUsers, userId)),
  };

  const localEmailPasswordStore = {
    createUser: ({ name, attributes }: CreateUserInput) =>
      Effect.sync(() => {
        const id = `user-${MutableHashMap.size(localUsers) + 1}`;
        const user: User = {
          id,
          ...(name !== undefined && { name }),
          createdAt: DateTime.nowUnsafe(),
          updatedAt: DateTime.nowUnsafe(),
          attributes: attributes ?? {},
        };
        MutableHashMap.set(localUsers, id, user);
        return { user, created: true };
      }),
    getPasswordHash: (userId: string) =>
      Effect.sync(() => MutableHashMap.get(localPasswordHashes, userId)),
    clearPasswordHash: (userId: string) =>
      Effect.sync(() => void MutableHashMap.remove(localPasswordHashes, userId)),
    setPasswordHash: (userId: string, hash: string) =>
      Effect.sync(() => {
        MutableHashMap.set(localPasswordHashes, userId, hash);
      }),
  };

  const makeLocalContext = async () => {
    const sessionManager = await Effect.runPromise(
      Effect.provide(
        make({
          sessionExpiresIn: { activePeriod: 3_600_000, idlePeriod: 1_800_000 },
        }),
        Context.merge(
          Context.merge(
            Context.make(SessionStore, localSessionStore),
            Context.make(UserStore, localUserStore),
          ),
          PlatformCrypto.context(),
        ),
      ).pipe(Effect.provide(Hooks.Default)),
    );
    return Context.merge(
      Context.make(SessionService, sessionManager),
      Context.merge(
        Context.merge(
          Context.make(EmailPasswordStore, localEmailPasswordStore),
          Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
        ),
        Context.merge(
          Context.merge(
            Context.make(UserStore, localUserStore),
            Context.make(IdentifierStore, localIdentifierStore),
          ),
          PlatformCrypto.context(),
        ),
      ),
    );
  };

  beforeEach(() => {
    MutableHashMap.clear(localUsers);
    MutableHashMap.clear(localIdentifierRecords);
    MutableHashMap.clear(localPasswordHashes);
    MutableHashMap.clear(localSessions);
  });

  it.effect(
    "signIn succeeds and returns the session even when afterSignIn hook fails (no dangling session)",
    () =>
      Effect.gen(function* () {
        const ctx = yield* Effect.promise(() => makeLocalContext());

        // First, register a user.
        const signUpResult = yield* Effect.gen(function* () {
          const svc = yield* EmailPassword.make();
          return yield* svc.signUp({ email: "alice@example.com", password: "hunter2!hunter2!" });
        }).pipe(Effect.provide(ctx), Effect.provide(Hooks.Default));
        expect(signUpResult.session).toBeDefined();

        MutableHashMap.clear(localSessions); // clear sign-up session so we can inspect sign-in session cleanly

        // A failing afterSignIn hook.
        const failingAfterSignIn = makePlugin({
          afterSignIn: () => Effect.fail(new Errors.AuthError({ message: "hook boom" })),
        });

        const signInResult = yield* Effect.gen(function* () {
          const svc = yield* EmailPassword.make();
          return yield* svc.signIn({ email: "alice@example.com", password: "hunter2!hunter2!" });
        }).pipe(
          Effect.provide(ctx),
          Effect.provide(composePlugins([failingAfterSignIn]).pipe(Layer.provide(Hooks.Default))),
        );

        // signIn must succeed (no error propagated) even though the hook failed.
        expect(signInResult.session).toBeDefined();
        expect(signInResult.identifier).toEqual({ type: "email", value: "alice@example.com" });

        // The session is live in the store — no dangling session.
        expect(
          signInResult.session && MutableHashMap.has(localSessions, signInResult.session.id),
        ).toBe(true);
        // The record carries the stored id; the token travels beside it.
        expect(signInResult.session?.id).toBe(sha256Hex(signInResult.token ?? ""));
      }),
  );

  it.effect(
    "signUp succeeds and returns the session even when afterSignUp hook fails (no dangling session)",
    () =>
      Effect.gen(function* () {
        const ctx = yield* Effect.promise(() => makeLocalContext());

        const failingAfterSignUp = makePlugin({
          afterSignUp: () => Effect.fail(new Errors.AuthError({ message: "hook boom" })),
        });

        const signUpResult = yield* Effect.gen(function* () {
          const svc = yield* EmailPassword.make();
          return yield* svc.signUp({ email: "bob@example.com", password: "hunter2!hunter2!" });
        }).pipe(
          Effect.provide(ctx),
          Effect.provide(composePlugins([failingAfterSignUp]).pipe(Layer.provide(Hooks.Default))),
        );

        // signUp must succeed (no error propagated) even though the hook failed.
        expect(signUpResult.session).toBeDefined();
        expect(signUpResult.identifier).toEqual({ type: "email", value: "bob@example.com" });

        // The session is live in the store — no dangling session.
        expect(
          signUpResult.session && MutableHashMap.has(localSessions, signUpResult.session.id),
        ).toBe(true);
        // The record carries the stored id; the token travels beside it.
        expect(signUpResult.session?.id).toBe(sha256Hex(signUpResult.token ?? ""));
      }),
  );
});

const signUpTwice = (testStore: typeof EmailPasswordStore.Service) =>
  Effect.gen(function* () {
    const testContext = yield* Effect.tryPromise({
      try: () => makeTestContext(testStore),
      catch: (cause) => new Errors.AuthError({ message: "test setup failed", cause }),
    }).pipe(Effect.orDie);
    const service = yield* EmailPassword.make({ antiEnumeration: true }).pipe(
      Effect.provide(testContext),
    );
    const signUp = (password: string) =>
      service.signUp({ email: "mint@example.com", password }).pipe(Effect.provide(testContext));
    const fresh = yield* signUp("strong-password-123");
    const duplicate = yield* signUp("another-strong-pw");

    return { fresh, duplicate };
  }).pipe(Effect.provide(Hooks.Default));

describe("EmailPasswordService — anti-enumeration sign-up mode", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
  });

  it.effect("default mode: duplicate email still returns EmailInUseError (unchanged)", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          yield* service.signUp({ email: "dup@example.com", password: "strong-password-123" });
          return yield* Effect.result(
            service.signUp({ email: "DUP@Example.com", password: "another-strong-pw" }),
          );
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("EmailInUseError");
    }),
  );

  it.effect("antiEnumeration mode: fresh and duplicate sign-ups are indistinguishable", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make({ antiEnumeration: true });
          const fresh = yield* service.signUp({
            email: "shape@example.com",
            password: "strong-password-123",
            name: "Fresh User",
          });
          const duplicate = yield* service.signUp({
            email: "Shape@Example.com",
            password: "different-strong-pw",
            name: "Attacker Supplied Name",
          });

          // Neither branch creates a session — no Set-Cookie on either at the
          // HTTP layer, so "a session came back" can't itself be the oracle.
          expect(fresh.session).toBeUndefined();
          expect(duplicate.session).toBeUndefined();

          // Same body shape: same set of top-level fields on both branches.
          expect(Array.sort(Struct.keys(duplicate), Order.String)).toEqual(
            Array.sort(Struct.keys(fresh), Order.String),
          );
          expect(fresh.method).toBe("email-password");
          expect(duplicate.method).toBe("email-password");
          expect(duplicate.identifier).toEqual({ type: "email", value: "shape@example.com" });

          // The duplicate branch never touches the real account: different user
          // id, and its fields reflect only what THIS request submitted.
          expect(duplicate.user.id).not.toBe(fresh.user.id);
          expect(duplicate.user.name).toBe("Attacker Supplied Name");

          // The real, pre-existing account is untouched (no second identifier or
          // password write landed against it).
          const identifiersForEmail = globalThis.Array.from(
            MutableHashMap.values(identifierRecords),
          ).filter(
            (identifier) => identifier.type === "email" && identifier.value === "shape@example.com",
          );
          expect(identifiersForEmail).toHaveLength(1);
          expect(identifiersForEmail[0]?.userId).toBe(fresh.user.id);
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
    }),
  );

  it.effect("antiEnumeration mode: the duplicate branch still hashes the submitted password", () =>
    Effect.gen(function* () {
      let hashCalls = 0;
      const realHasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const spyHasher: typeof PasswordHasher.Service = {
        algorithm: realHasher.algorithm,
        hash: (password) => {
          hashCalls++;
          return realHasher.hash(password);
        },
        verify: (password, hash) => realHasher.verify(password, hash),
      };

      const sessionManager = yield* Effect.provide(
        make(sessionConfig),
        Context.merge(
          Context.merge(
            Context.make(SessionStore, sessionStore),
            Context.make(UserStore, userStore),
          ),
          PlatformCrypto.context(),
        ),
      ).pipe(Effect.provide(Hooks.Default));

      const ctx = Context.merge(
        Context.make(SessionService, sessionManager),
        Context.merge(
          Context.merge(
            Context.make(EmailPasswordStore, emailPasswordStore),
            Context.make(PasswordHasher, spyHasher),
          ),
          Context.merge(
            Context.merge(
              Context.make(UserStore, userStore),
              Context.make(IdentifierStore, identifierStore),
            ),
            PlatformCrypto.context(),
          ),
        ),
      );

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make({ antiEnumeration: true });
          yield* service.signUp({ email: "hash@example.com", password: "strong-password-123" });
          return yield* service.signUp({
            email: "Hash@Example.com",
            password: "another-strong-pw",
          });
        }),
        ctx,
      ).pipe(Effect.provide(Hooks.Default));

      // One hash for the fresh branch, one for the duplicate branch.
      expect(hashCalls).toBe(2);
    }),
  );

  it.effect("antiEnumeration mode: the stand-in's id comes from the store's newUserId", () =>
    Effect.gen(function* () {
      const minted: string[] = [];
      const store: typeof EmailPasswordStore.Service = {
        ...emailPasswordStore,
        newUserId: () =>
          Effect.sync(() => {
            const id = `user-${MutableHashMap.size(users) + 1 + minted.length}`;
            minted.push(id);
            return id;
          }),
      };

      const minting = yield* signUpTwice(store);
      expect(minting.fresh.user.id).toBe("user-1");
      // Minted by the store, so it has the shape of the store's own ids, and
      // it names no user.
      expect(minted).toEqual([minting.duplicate.user.id]);
      expect(minting.duplicate.user.id).toMatch(/^user-\d+$/);
      expect(MutableHashMap.has(users, minting.duplicate.user.id)).toBe(false);
      // One timestamp for both, as a store's `createUser` sets them.
      expect(minting.duplicate.user.updatedAt).toBe(minting.duplicate.user.createdAt);

      // Without the seam the stand-in's id is a random UUID.
      MutableHashMap.clear(users);
      MutableHashMap.clear(identifierRecords);
      const fallback = yield* signUpTwice(emailPasswordStore);
      expect(fallback.duplicate.user.id).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
      );
    }),
  );

  // The address is found taken at the insert rather than at the pre-check.
  // Each store seeds the owner's row from inside `createUser`, after the
  // sign-up's pre-check found the address free.
  const owner: User = {
    id: "owner",
    createdAt: DateTime.nowUnsafe(),
    updatedAt: DateTime.nowUnsafe(),
    attributes: {},
  };
  const seedOwner = (email: string) => {
    MutableHashMap.set(users, owner.id, owner);
    seedEmailIdentifier(owner.id, email, false);
    MutableHashMap.set(passwordHashes, owner.id, "owner-hash");
  };
  const takenAtInsert: ReadonlyArray<{
    readonly name: string;
    readonly store: (email: string) => typeof EmailPasswordStore.Service;
  }> = [
    {
      name: "a writer that returns the existing owner with created: false",
      store: (email) => ({
        ...emailPasswordStore,
        createUser: () =>
          Effect.sync(() => {
            seedOwner(email);
            return { user: owner, created: false };
          }),
      }),
    },
    {
      name: "a plain insert that loses the identifier claim to a concurrent sign-up",
      store: (email) => ({
        ...emailPasswordStore,
        createUser: (input) =>
          Effect.gen(function* () {
            seedOwner(email);
            return yield* emailPasswordStore.createUser(input);
          }),
      }),
    },
  ];

  it.each(takenAtInsert)(
    "antiEnumeration mode: $name answers as the pre-check duplicate does",
    async ({ store }) => {
      let hashCalls = 0;
      const realHasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const spyHasher: typeof PasswordHasher.Service = {
        algorithm: realHasher.algorithm,
        hash: (password) => {
          hashCalls++;
          return realHasher.hash(password);
        },
        verify: (password, hash) => realHasher.verify(password, hash),
      };
      const signUp = (testStore: typeof EmailPasswordStore.Service, email: string) =>
        Effect.gen(function* () {
          const testContext = yield* Effect.tryPromise({
            try: () => makeTestContext(testStore, spyHasher),
            catch: (cause) => new Errors.AuthError({ message: "test setup failed", cause }),
          }).pipe(Effect.orDie);
          const service = yield* EmailPassword.make({ antiEnumeration: true }).pipe(
            Effect.provide(testContext),
          );
          return yield* service
            .signUp({ email, password: "attacker-password-123", name: "Attacker" })
            .pipe(Effect.provide(testContext));
        }).pipe(Effect.provide(Hooks.Default));

      // The reference answer: the pre-check finds the address taken.
      seedEmailIdentifier("someone", "precheck@example.com", false);
      const precheck = await Effect.runPromise(signUp(emailPasswordStore, "precheck@example.com"));
      const precheckHashes = hashCalls;

      const result = await Effect.runPromise(
        signUp(store("victim@example.com"), "victim@example.com"),
      );

      // Same shape as the pre-check duplicate, with no session.
      expect(result.session).toBeUndefined();
      expect(Array.sort(Struct.keys(result), Order.String)).toEqual(
        Array.sort(Struct.keys(precheck), Order.String),
      );
      expect(Array.sort(Struct.keys(result.user), Order.String)).toEqual(
        Array.sort(Struct.keys(precheck.user), Order.String),
      );
      expect(result.identifier).toEqual({ type: "email", value: "victim@example.com" });
      expect(result.method).toBe(precheck.method);
      expect(result.user.id).not.toBe(owner.id);
      // The submitted password is hashed, as on the pre-check branch.
      expect(precheckHashes).toBe(1);
      expect(hashCalls).toBe(2);
      // Nothing landed on the owner.
      expect(Option.getOrUndefined(MutableHashMap.get(passwordHashes, owner.id))).toBe(
        "owner-hash",
      );
      expect(MutableHashMap.size(sessions)).toBe(0);
      expect(
        globalThis.Array.from(MutableHashMap.values(identifierRecords))
          .filter((identifier) => identifier.value === "victim@example.com")
          .map(({ userId, verified }) => ({ userId, verified })),
      ).toEqual([{ userId: owner.id, verified: false }]);
    },
  );
});
/** A `UserService` declaring `serverOnly`, over a store sign-up never reads. */
const userServiceLayer = (serverOnly: ReadonlyArray<string>) =>
  UserService.layer({ serverOnlyAttributes: serverOnly }).pipe(
    Layer.provide(
      Layer.succeed(UserServiceStore)({
        get: () => Effect.succeedNone,
        update: (user) => Effect.succeed(user),
        updateProfile: () => Effect.succeedNone,
        updateAttributes: () => Effect.succeedNone,
        delete: () => Effect.void,
      }),
    ),
  );

describe("EmailPasswordService — sign-up never stores authority-bearing attributes", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(sessions);
    createdWith.length = 0;
  });

  /** Every key a sign-up must drop by default, and one it keeps. */
  const forged = {
    role: "admin",
    banned: false,
    banReason: "none",
    banExpires: 0,
    scimUserName: "ceo",
    scimDeactivated: false,
    scimExternalId: "idp-1",
    isAnonymous: true,
    plan: "pro",
  };

  it.effect("drops role, the ban keys, the SCIM keys and isAnonymous, and keeps the rest", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const result = yield* Effect.gen(function* () {
        const service = yield* EmailPassword.make();
        return yield* service.signUp({
          email: "forge@example.com",
          password: "strong-password-123",
          attributes: forged,
        });
      }).pipe(Effect.provide(testContext), Effect.provide(Hooks.Default));

      expect(result.user.attributes).toEqual({ plan: "pro" });
      expect(Option.getOrUndefined(MutableHashMap.get(users, result.user.id))?.attributes).toEqual({
        plan: "pro",
      });
    }),
  );

  it.effect("drops the UserService's own server-only attributes when it is in context", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const result = yield* Effect.gen(function* () {
        const service = yield* EmailPassword.make();
        return yield* service.signUp({
          email: "tier@example.com",
          password: "strong-password-123",
          attributes: { tier: "gold", role: "admin", plan: "pro" },
        });
      }).pipe(
        Effect.provide(
          Layer.mergeAll(
            Layer.succeedContext(testContext),
            userServiceLayer(["role", "tier"]),
            Hooks.Default,
          ),
        ),
      );

      expect(result.user.attributes).toEqual({ plan: "pro" });
    }),
  );

  it.effect(
    "follows a UserService that opted out of server-only attributes, but still drops the ban and SCIM keys",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const result = yield* Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          return yield* service.signUp({
            email: "optout@example.com",
            password: "strong-password-123",
            attributes: forged,
          });
        }).pipe(
          Effect.provide(
            Layer.mergeAll(Layer.succeedContext(testContext), userServiceLayer([]), Hooks.Default),
          ),
        );

        expect(result.user.attributes).toEqual({ role: "admin", plan: "pro" });
      }),
  );

  it.effect("drops a role a beforeSignUp hook adds", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const promote = makePlugin({
        beforeSignUp: (input) =>
          Effect.succeed({ ...input, attributes: { ...input.attributes, role: "admin" } }),
      });
      const result = yield* Effect.gen(function* () {
        const service = yield* EmailPassword.make();
        return yield* service.signUp({
          email: "hooked@example.com",
          password: "strong-password-123",
          attributes: { plan: "pro" },
        });
      }).pipe(
        Effect.provide(testContext),
        Effect.provide(composePlugins([promote]).pipe(Layer.provide(Hooks.Default))),
      );

      expect(result.user.attributes).toEqual({ plan: "pro" });
    }),
  );

  it.effect(
    "answers an address another user holds with a stand-in stripped the same way (antiEnumeration)",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const { fresh, duplicate } = yield* Effect.gen(function* () {
          const service = yield* EmailPassword.make({ antiEnumeration: true });

          return {
            fresh: yield* service.signUp({
              email: "standin@example.com",
              password: "strong-password-123",
              attributes: forged,
            }),
            duplicate: yield* service.signUp({
              email: "standin@example.com",
              password: "strong-password-456",
              attributes: forged,
            }),
          };
        }).pipe(Effect.provide(testContext), Effect.provide(Hooks.Default));

        expect(fresh.user.attributes).toEqual({ plan: "pro" });
        expect(duplicate.user.attributes).toEqual(fresh.user.attributes);
      }),
  );
});

/** A sign-up for `policy@example.com` under `config`. */
const policySignUp = (password: string, config?: EmailPassword.EmailPasswordConfig) =>
  Effect.gen(function* () {
    const service = yield* EmailPassword.make(config);
    return yield* service.signUp({ email: "policy@example.com", password });
  });

/** A password change for `user-policy`, whose current password is "the current password". */
const policyChange = (newPassword: string) =>
  Effect.gen(function* () {
    const service = yield* EmailPassword.make();
    return yield* service.changePassword({
      userId: "user-policy",
      currentPassword: "the current password",
      newPassword,
    });
  });

/** A gate that answers `enrolled` for every user. */
const policyGate = (enrolled: boolean) =>
  Context.make(EmailPassword.SecondFactorGate, {
    required: () => Effect.succeed(enrolled),
    begin: () => Effect.succeed({ token: "t", expiresAt: DateTime.makeUnsafe(0) }),
  });

/** Run `effect` in the test context plus `extra`, as a `Result`. */
const inPolicyContext = <A, E>(
  effect: Effect.Effect<A, E, Effect.Services<ReturnType<typeof EmailPassword.make>>>,
  extra: Context.Context<never> = Context.empty(),
) =>
  Effect.flatMap(
    Effect.promise(() => makeTestContext()),
    (context) => Effect.result(effect).pipe(Effect.provide(Context.merge(context, extra))),
  ).pipe(Effect.provide(Hooks.Default));

/** The policy error a run failed with, if any. */
const policyFailure = <A, E>(result: Result.Result<A, E>) =>
  Result.isFailure(result) && result.failure instanceof Errors.PasswordPolicyError
    ? result.failure
    : undefined;

/** Seed `user-policy` with the password "the current password". */
const seedPolicyUser = async () => {
  const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
  const { hash } = await Effect.runPromise(hasher.hash("the current password"));
  const user: User = {
    id: "user-policy",
    createdAt: DateTime.nowUnsafe(),
    updatedAt: DateTime.nowUnsafe(),
    attributes: {},
  };
  MutableHashMap.set(users, user.id, user);
  seedEmailIdentifier(user.id, "policy@example.com", true);
  MutableHashMap.set(passwordHashes, user.id, hash);
};

const clearStores = () => {
  MutableHashMap.clear(users);
  MutableHashMap.clear(identifierRecords);
  MutableHashMap.clear(passwordHashes);
  MutableHashMap.clear(sessions);
};

describe("EmailPasswordService — the policy for a new password", () => {
  beforeEach(clearStores);

  it.effect("refuses a sign-up under 15 characters by default", () =>
    Effect.gen(function* () {
      const short = policyFailure(yield* inPolicyContext(policySignUp("fourteen-chars")));
      expect(short?.code).toBe("PASSWORD_TOO_SHORT");
      expect(short?.params).toEqual({ minLength: 15 });
      expect(Result.isSuccess(yield* inPolicyContext(policySignUp("fifteen-chars!!")))).toBe(true);
    }),
  );

  it.effect("counts code points of the NFC form, not UTF-16 units", () =>
    Effect.gen(function* () {
      // Fifteen emoji are thirty UTF-16 units: within a maximum of 20 code points.
      const emoji = "\u{1F511}".repeat(15);
      const signedUp = yield* inPolicyContext(policySignUp(emoji, { maxPasswordLength: 20 }));
      expect(Result.isSuccess(signedUp)).toBe(true);
      clearStores();
      // Fourteen letters with combining accents are fourteen code points once composed.
      const decomposed = "é".repeat(14);
      expect(policyFailure(yield* inPolicyContext(policySignUp(decomposed)))?.code).toBe(
        "PASSWORD_TOO_SHORT",
      );
    }),
  );

  it.effect("refuses surrounding whitespace unless turned off, and never trims", () =>
    Effect.gen(function* () {
      expect(
        policyFailure(yield* inPolicyContext(policySignUp(" correct horse battery")))?.code,
      ).toBe("PASSWORD_SURROUNDING_WHITESPACE");
      expect(
        policyFailure(yield* inPolicyContext(policySignUp("correct horse battery\t")))?.code,
      ).toBe("PASSWORD_SURROUNDING_WHITESPACE");
      const allowed = yield* inPolicyContext(
        policySignUp(" correct horse battery ", { rejectSurroundingWhitespace: false }),
      );
      assert(Result.isSuccess(allowed), "the sign-up succeeds");
      const stored = Option.getOrElse(
        MutableHashMap.get(passwordHashes, allowed.success.user.id),
        () => "",
      );
      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      expect(yield* hasher.verify(" correct horse battery ", stored)).toBe(true);
      expect(yield* hasher.verify("correct horse battery", stored)).toBe(false);
    }),
  );

  it.effect("takes a number as the minimum for every account", () =>
    Effect.gen(function* () {
      const signedUp = yield* inPolicyContext(policySignUp("eight-ch", { minPasswordLength: 8 }));
      expect(Result.isSuccess(signedUp)).toBe(true);
    }),
  );

  describe("on a password change, the minimum follows the second factor", () => {
    it.effect("8 with a second factor", () =>
      Effect.gen(function* () {
        yield* Effect.promise(() => seedPolicyUser());
        const changed = yield* inPolicyContext(policyChange("ten-chars!"), policyGate(true));
        expect(Result.isSuccess(changed)).toBe(true);
      }),
    );

    it.effect("15 without one, or without a gate", () =>
      Effect.gen(function* () {
        yield* Effect.promise(() => seedPolicyUser());
        expect(
          policyFailure(yield* inPolicyContext(policyChange("ten-chars!"), policyGate(false)))
            ?.code,
        ).toBe("PASSWORD_TOO_SHORT");
        expect(policyFailure(yield* inPolicyContext(policyChange("ten-chars!")))?.code).toBe(
          "PASSWORD_TOO_SHORT",
        );
      }),
    );

    it.effect("never under 8, second factor or not", () =>
      Effect.gen(function* () {
        yield* Effect.promise(() => seedPolicyUser());
        expect(
          policyFailure(yield* inPolicyContext(policyChange("seven-c"), policyGate(true)))?.code,
        ).toBe("PASSWORD_TOO_SHORT");
      }),
    );
  });
});

/** A PBKDF2 hash of `password` exactly as given, as hashers wrote before NFC. */
const legacyRawHash = async (password: string): Promise<string> => {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await globalThis.crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: 1000, hash: "SHA-256" },
    keyMaterial,
    256,
  );
  return `pbkdf2-sha256$1000$${Buffer.from(salt).toString("hex")}$${Buffer.from(bits).toString("hex")}`;
};

describe("EmailPasswordService — passwords are hashed in NFC", () => {
  beforeEach(clearStores);

  const composed = "café au lait, s'il vous plaît";
  const decomposed = composed.normalize("NFD");

  it.effect("a password typed decomposed signs in to an account made with it composed", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* EmailPassword.make();
          yield* service.signUp({ email: "nfc@example.com", password: composed });
          return yield* service.signIn({ email: "nfc@example.com", password: decomposed });
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));
      expect(result.session).toBeDefined();
    }),
  );

  it.effect(
    "a hash of the password as typed, from before normalisation, verifies and is replaced",
    () =>
      Effect.gen(function* () {
        const testContext = yield* Effect.promise(() => makeTestContext());
        const user: User = {
          id: "user-nfc",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        };
        MutableHashMap.set(users, user.id, user);
        seedEmailIdentifier(user.id, "legacy@example.com", true);
        // What a hasher wrote before it normalised: the decomposed form as typed.
        const legacy = yield* Effect.promise(() => legacyRawHash(decomposed));
        MutableHashMap.set(passwordHashes, user.id, legacy);

        const result = yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* EmailPassword.make();
            return yield* service.signIn({ email: "legacy@example.com", password: decomposed });
          }),
          testContext,
        ).pipe(Effect.provide(Hooks.Default));
        expect(result.session).toBeDefined();

        const replaced = Option.getOrElse(MutableHashMap.get(passwordHashes, user.id), () => "");
        expect(replaced).not.toBe(legacy);
        // The new hash is of the NFC form: it matches without the raw-form fallback.
        const check = yield* Password.checkPassword(
          Password.pbkdf2Hasher({ iterations: 1000 }),
          decomposed,
          replaced,
        );
        expect(check).toEqual({ valid: true, rehash: false });
      }),
  );
});
