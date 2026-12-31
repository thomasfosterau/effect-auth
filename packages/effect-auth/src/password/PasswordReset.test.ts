import { sha256Hex } from "../testing/Sha256.ts";
import { describe, expect, beforeEach, assert } from "vite-plus/test";
import { it } from "@effect/vitest";
import { type RateLimitEntry, RateLimitStore } from "../RateLimit.ts";
import { memoryDeviceAuthorizationStore, memoryRateLimitStore } from "../testing/MemoryStores.ts";
import {
  type DeviceAuthorizationRecord,
  DeviceAuthorizationStore,
} from "../DeviceAuthorization.ts";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import { Hooks } from "../Hooks.ts";
import * as PlatformCrypto from "../PlatformCrypto.ts";
import {
  type PasswordResetToken,
  PasswordResetStore,
  PasswordResetUserStore,
} from "./PasswordReset.ts";
import * as PasswordReset from "./PasswordReset.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "../Identifier.ts";
import { make, SessionService } from "../SessionService.ts";
import { SessionStore } from "../SessionStore.ts";
import { UserStore } from "../UserStore.ts";
import { PasswordHasher } from "./Password.ts";
import * as Password from "./Password.ts";
import type { Session, User, SessionConfig } from "../Types.ts";
import { inlineDeliveryScheduler } from "../testing/Delivery.ts";
import { looseCollationIdentifierStore } from "../testing/LooseCollation.ts";
import { memorySessionStore } from "../testing/MemoryStores.ts";
import type { SessionAttributesUpdate, SessionTouch } from "../SessionStore.ts";
import { TrustedDeviceStore } from "../TrustedDevice.ts";

/** The no-op hooks, with the detached sends run in place so a test reads them on return. */
const TestHooks = Layer.merge(Hooks.Default, inlineDeliveryScheduler);

const users = MutableHashMap.empty<string, User>();
const identifierRecords = MutableHashMap.empty<string, Identifier>();
const passwordHashes = MutableHashMap.empty<string, string>();
const resetTokens = MutableHashMap.empty<string, PasswordResetToken>();
const sessions = MutableHashMap.empty<string, Session>();
const sentEmails: Array<{ email: string; token: string }> = [];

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

const passwordResetUserStore = {
  setPasswordHash: (userId: string, hash: string) =>
    Effect.sync(() => {
      MutableHashMap.set(passwordHashes, userId, hash);
    }),
};

const passwordResetStore = {
  create: (reset: PasswordResetToken) =>
    Effect.sync(() => {
      MutableHashMap.set(resetTokens, reset.token, reset);
      return reset;
    }),

  get: (token: string) => Effect.sync(() => MutableHashMap.get(resetTokens, token)),

  consume: (token: string) =>
    Effect.sync(() => {
      const found = Option.getOrNull(MutableHashMap.get(resetTokens, token));
      MutableHashMap.remove(resetTokens, token);
      return Option.fromNullishOr(found);
    }),

  delete: (token: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(resetTokens, token);
    }),

  deleteByUserId: (userId: string) =>
    Effect.sync(() => {
      MutableHashMap.forEach(resetTokens, (reset, token) => {
        if (reset.userId === userId) {
          MutableHashMap.remove(resetTokens, token);
        }
      });
    }),
};

const sessionConfig: SessionConfig = {
  sessionExpiresIn: {
    activePeriod: 1000 * 60 * 60 * 24,
    idlePeriod: 1000 * 60 * 60 * 12,
  },
};

const makeTestContext = async (
  rateLimits: MutableHashMap.MutableHashMap<string, RateLimitEntry> = MutableHashMap.empty(),
) => {
  const sessionManager = await Effect.runPromise(
    Effect.provide(
      make(sessionConfig),
      Context.merge(
        Context.merge(Context.make(SessionStore, sessionStore), Context.make(UserStore, userStore)),
        PlatformCrypto.context(),
      ),
    ).pipe(Effect.provide(TestHooks)),
  );

  return Context.add(
    Context.merge(
      Context.make(SessionService, sessionManager),
      Context.merge(
        Context.make(SessionStore, sessionStore),
        Context.merge(
          Context.make(UserStore, userStore),
          Context.merge(
            Context.make(PasswordResetStore, passwordResetStore),
            Context.merge(
              Context.merge(
                Context.make(PasswordResetUserStore, passwordResetUserStore),
                Context.make(PasswordHasher, Password.pbkdf2Hasher({ iterations: 1000 })),
              ),
              Context.merge(
                Context.make(IdentifierStore, identifierStore),
                PlatformCrypto.context(),
              ),
            ),
          ),
        ),
      ),
    ),
    RateLimitStore,
    memoryRateLimitStore(rateLimits),
  );
};

const seedReset = (userId: string, email: string, raw: string) => {
  const now = DateTime.toEpochMillis(DateTime.nowUnsafe());
  MutableHashMap.set(resetTokens, sha256Hex(raw), {
    token: sha256Hex(raw),
    userId,
    email,
    createdAt: DateTime.makeUnsafe(now),
    expiresAt: DateTime.makeUnsafe(now + 60_000),
  });
};
const seedUser = (id: string): User => {
  const user: User = {
    id,
    createdAt: DateTime.nowUnsafe(),
    updatedAt: DateTime.nowUnsafe(),
    attributes: {},
  };
  MutableHashMap.set(users, user.id, user);
  return user;
};
/** A device grant the squatter approved and has not polled yet. */
const approvedGrant = (userId: string): DeviceAuthorizationRecord => {
  const now = DateTime.nowUnsafe();
  return {
    deviceCode: sha256Hex(`device-${userId}`),
    userCode: sha256Hex(`user-code-${userId}`),
    clientId: "cli",
    scopes: [],
    status: "approved",
    userId,
    createdAt: now,
    expiresAt: DateTime.add(now, { milliseconds: 60_000 }),
    lastPolledAt: now,
    interval: 5,
  };
};
/** Redeem `raw` with `grants` as the device-grant store. */
const redeem = (
  raw: string,
  grants: MutableHashMap.MutableHashMap<string, DeviceAuthorizationRecord>,
) =>
  Effect.flatMap(
    Effect.promise(() => makeTestContext()),
    (context) =>
      Effect.provide(
        Effect.gen(function* () {
          const service = yield* PasswordReset.make({ sendResetPassword: () => Effect.void });
          return yield* Effect.result(service.resetPassword(raw, "victim-new-password"));
        }),
        Context.add(context, DeviceAuthorizationStore, memoryDeviceAuthorizationStore(grants)),
      ),
  ).pipe(Effect.provide(TestHooks));

describe("PasswordResetService", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(identifierRecords);
    MutableHashMap.clear(passwordHashes);
    MutableHashMap.clear(resetTokens);
    MutableHashMap.clear(sessions);
    sentEmails.splice(0, sentEmails.length);
  });

  it.effect("should issue a password reset token and send email for existing users", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const user: User = {
        id: "user-reset-1",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "reset@example.com", false);

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* PasswordReset.make({
            sendResetPassword: (email, token) =>
              Effect.sync(() => {
                sentEmails.push({ email, token });
              }),
          });

          yield* service.requestPasswordReset("reset@example.com");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentEmails.length).toBe(1);
      expect(sentEmails[0]?.email).toBe("reset@example.com");
      expect(MutableHashMap.size(resetTokens)).toBe(1);
    }),
  );

  it.effect("sends nothing for a look-alike address a loose store matches to another account", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const bob: User = {
        id: "user-bob",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, bob.id, bob);
      seedEmailIdentifier(bob.id, "bob@example.com", true);

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* PasswordReset.make({
            sendResetPassword: (email, token) =>
              Effect.sync(() => {
                sentEmails.push({ email, token });
              }),
          });
          // A store under a case- and accent-insensitive collation answers
          // these with Bob's record; none of them may reach Bob's account.
          yield* service.requestPasswordReset("bob@exämple.com");
          yield* service.requestPasswordReset("ｂｏｂ@example.com");
          expect(sentEmails).toEqual([]);
          // Each is an unknown address: it gets a marker, never a row of Bob's.
          expect(
            Array.filter(MutableHashMap.values(resetTokens), (value) => value.userId === bob.id),
          ).toEqual([]);

          // Bob's own address still gets Bob's link, at the stored address.
          yield* service.requestPasswordReset("  Bob@Example.com ");
        }).pipe(
          Effect.provideService(IdentifierStore, looseCollationIdentifierStore(identifierRecords)),
        ),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentEmails.map((sent) => sent.email)).toEqual(["bob@example.com"]);
      const reset = Option.getOrUndefined(
        Array.findFirst(MutableHashMap.values(resetTokens), (value) => value.userId === bob.id),
      );
      expect(reset?.userId).toBe(bob.id);
      expect(reset?.email).toBe("bob@example.com");
    }),
  );

  it.effect("should not reveal whether an email exists", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* PasswordReset.make({
            sendResetPassword: () => Effect.void,
          });

          yield* service.requestPasswordReset("missing@example.com");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(sentEmails.length).toBe(0);
      // A marker stands in for the reset row, so the store work matches a known address's.
      expect(MutableHashMap.size(resetTokens)).toBe(1);
    }),
  );

  it.effect("makes the same store writes for an unknown address as for a known one", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const user: User = {
        id: "user-reset-writes",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "known@example.com", false);

      const writes: Array<string> = [];
      const recordingStore = {
        ...passwordResetStore,
        create: (reset: PasswordResetToken) =>
          Effect.sync(() => writes.push("create")).pipe(
            Effect.andThen(passwordResetStore.create(reset)),
          ),
        deleteByUserId: (userId: string) =>
          Effect.sync(() => writes.push("deleteByUserId")).pipe(
            Effect.andThen(passwordResetStore.deleteByUserId(userId)),
          ),
      };
      const request = (email: string) =>
        Effect.provide(
          Effect.gen(function* () {
            const service = yield* PasswordReset.make({ sendResetPassword: () => Effect.void });
            yield* service.requestPasswordReset(email);
          }).pipe(Effect.provideService(PasswordResetStore, recordingStore)),
          testContext,
        ).pipe(Effect.provide(TestHooks));

      yield* request("known@example.com");
      const known = writes.splice(0);
      yield* request("unknown@example.com");
      expect(writes).toEqual(known);
      expect(known).toEqual(["deleteByUserId", "create"]);

      // A repeat request for the unknown address replaces its marker.
      yield* request("unknown@example.com");
      expect(MutableHashMap.size(resetTokens)).toBe(2);
    }),
  );

  it.effect("never resets a password through an unknown address's marker", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* PasswordReset.make({ sendResetPassword: () => Effect.void });
          yield* service.requestPasswordReset("nobody@example.com");
          // Were the marker's token known, redeeming it still finds no account.
          const [marker] = MutableHashMap.values(resetTokens);
          assert(marker !== undefined);
          yield* passwordResetStore.create({ ...marker, token: sha256Hex("guessed") });
          return yield* Effect.flip(service.resetPassword("guessed", "new-password-123"));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("PasswordResetError");
      expect(MutableHashMap.size(passwordHashes)).toBe(0);
    }),
  );

  it.effect("should revoke sessions by default on password reset", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const oldHash = yield* hasher.hash("old-password-123");

      const user: User = {
        id: "user-reset-2",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };

      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "session-reset@example.com", false);
      MutableHashMap.set(passwordHashes, user.id, oldHash.hash);

      // Seed with the hash as key (the service looks up by hash).
      const resetToken: PasswordResetToken = {
        token: sha256Hex("token-123"),
        userId: user.id,
        email: "session-reset@example.com",
        createdAt: yield* DateTime.now,
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 60_000 }),
      };

      MutableHashMap.set(resetTokens, resetToken.token, resetToken);
      MutableHashMap.set(sessions, "session-1", {
        id: "session-1",
        userId: user.id,
        createdAt: yield* DateTime.now,
        lastActivityAt: yield* DateTime.now,
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 3600_000 }),
        attributes: {},
      });

      // No revokeSessionsOnPasswordReset option — default should revoke sessions.

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* PasswordReset.make({
            sendResetPassword: () => Effect.void,
          });

          return yield* service.resetPassword("token-123", "new-password-123");
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      const updatedHash = Option.getOrUndefined(MutableHashMap.get(passwordHashes, user.id));
      expect(result.userId).toBe(user.id);
      expect(result.reset).toBe(true);
      expect(updatedHash).toBeDefined();
      expect(updatedHash).not.toBe(oldHash.hash);
      expect(MutableHashMap.size(resetTokens)).toBe(0);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect("refuses a new password the policy refuses, and keeps the token for a retry", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const user = seedUser("user-reset-policy");
      seedEmailIdentifier(user.id, "policy-reset@example.com", true);
      seedReset(user.id, "policy-reset@example.com", "token-policy");

      const attempt = (password: string) =>
        Effect.provide(
          Effect.gen(function* () {
            const service = yield* PasswordReset.make({ sendResetPassword: () => Effect.void });
            return yield* Effect.result(service.resetPassword("token-policy", password));
          }),
          testContext,
        ).pipe(Effect.provide(TestHooks));

      const short = yield* attempt("fourteen-chars");
      assert(Result.isFailure(short), "a short password is refused");
      assert(short.failure._tag === "PasswordPolicyError", "the policy's own refusal");
      expect(short.failure.code).toBe("PASSWORD_TOO_SHORT");
      expect(short.failure.message).toBe("Password must be at least 15 characters");
      const padded = yield* attempt(" a long enough password");
      assert(Result.isFailure(padded), "a padded password is refused");
      expect(padded.failure.message).toBe("Password must not start or end with a space");
      expect(MutableHashMap.size(resetTokens)).toBe(1);
      expect(Result.isSuccess(yield* attempt("a long enough password"))).toBe(true);
    }),
  );

  it.effect("sets one password from concurrent resets with one token", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const user: User = {
        id: "user-reset-race",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };
      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "race-reset@example.com", true);
      const resetToken: PasswordResetToken = {
        token: sha256Hex("token-race"),
        userId: user.id,
        email: "race-reset@example.com",
        createdAt: yield* DateTime.now,
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 60_000 }),
      };
      MutableHashMap.set(resetTokens, resetToken.token, resetToken);

      const passwords = ["first-new-password", "second-new-password"];
      const results = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* PasswordReset.make({ sendResetPassword: () => Effect.void });
          return yield* Effect.forEach(
            passwords,
            (password) => Effect.result(service.resetPassword("token-race", password)),
            { concurrency: "unbounded" },
          );
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(results.filter(Result.isSuccess)).toHaveLength(1);
      const winner = passwords[results.findIndex(Result.isSuccess)] ?? "";
      const stored = Option.getOrUndefined(MutableHashMap.get(passwordHashes, user.id)) ?? "";
      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      expect(yield* hasher.verify(winner, stored)).toBe(true);
    }),
  );

  it.effect("should not revoke sessions when revokeSessionsOnPasswordReset is false", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const hasher = Password.pbkdf2Hasher({ iterations: 1000 });
      const oldHash = yield* hasher.hash("old-password-123");

      const user: User = {
        id: "user-reset-3",
        createdAt: yield* DateTime.now,
        updatedAt: yield* DateTime.now,
        attributes: {},
      };

      MutableHashMap.set(users, user.id, user);
      seedEmailIdentifier(user.id, "session-keep@example.com", true);
      MutableHashMap.set(passwordHashes, user.id, oldHash.hash);

      const resetToken: PasswordResetToken = {
        token: sha256Hex("token-456"),
        userId: user.id,
        email: "session-keep@example.com",
        createdAt: yield* DateTime.now,
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 60_000 }),
      };

      MutableHashMap.set(resetTokens, resetToken.token, resetToken);
      MutableHashMap.set(sessions, "session-2", {
        id: "session-2",
        userId: user.id,
        createdAt: yield* DateTime.now,
        lastActivityAt: yield* DateTime.now,
        expiresAt: DateTime.add(yield* DateTime.now, { milliseconds: 3600_000 }),
        attributes: {},
      });

      const revokedDevices: string[] = [];
      const devices: typeof TrustedDeviceStore.Service = {
        upsert: (record) => Effect.succeed(record),
        getByTokenHash: () => Effect.succeedNone,
        delete: () => Effect.void,
        deleteByUserId: (userId) => Effect.sync(() => void revokedDevices.push(userId)),
      };

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* PasswordReset.make({
            revokeSessionsOnPasswordReset: false,
            sendResetPassword: () => Effect.void,
          });

          return yield* service.resetPassword("token-456", "new-password-123");
        }),
        Context.add(testContext, TrustedDeviceStore, devices),
      ).pipe(Effect.provide(TestHooks));
      // Trusted devices go whatever the session setting.
      expect(revokedDevices).toEqual([user.id]);

      const updatedHash = Option.getOrUndefined(MutableHashMap.get(passwordHashes, user.id));
      expect(result.userId).toBe(user.id);
      expect(result.reset).toBe(true);
      expect(updatedHash).toBeDefined();
      expect(updatedHash).not.toBe(oldHash.hash);
      expect(MutableHashMap.size(resetTokens)).toBe(0);
      expect(MutableHashMap.size(sessions)).toBe(1);
    }),
  );

  it.effect("should fail for invalid reset tokens", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* PasswordReset.make({
            sendResetPassword: () => Effect.void,
          });

          return yield* Effect.result(service.resetPassword("missing-token", "new-password-123"));
        }),
        testContext,
      ).pipe(Effect.provide(TestHooks));

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("PasswordResetError");
    }),
  );

  describe("the link proves the address it was sent to", () => {
    it.effect(
      "is the first proof of an unverified address: the squatter's grants go and the address is verified",
      () =>
        Effect.gen(function* () {
          const squat = seedUser("user-reset-squat");
          const identifier = seedEmailIdentifier(squat.id, "squatted@example.com", false);
          seedReset(squat.id, "squatted@example.com", "token-squat");
          const grant = approvedGrant(squat.id);
          const grants = MutableHashMap.make([grant.deviceCode, grant]);

          const result = yield* redeem("token-squat", grants);

          assert(Result.isSuccess(result));
          expect(MutableHashMap.size(grants)).toBe(0);
          const proven = Option.getOrUndefined(
            MutableHashMap.get(identifierRecords, identifier.id),
          );
          expect(proven?.verified).toBe(true);
        }),
    );

    it.effect("ends the old holder's pending grants on a verified address too", () =>
      Effect.gen(function* () {
        const owner = seedUser("user-reset-owner");
        seedEmailIdentifier(owner.id, "owned@example.com", true);
        seedReset(owner.id, "owned@example.com", "token-owned");
        const grant = approvedGrant(owner.id);
        const grants = MutableHashMap.make([grant.deviceCode, grant]);

        const result = yield* redeem("token-owned", grants);

        assert(Result.isSuccess(result));
        expect(MutableHashMap.size(grants)).toBe(0);
      }),
    );

    it.effect("refuses a link once the account no longer holds the address", () =>
      Effect.gen(function* () {
        const moved = seedUser("user-reset-moved");
        seedEmailIdentifier(moved.id, "new-address@example.com", true);
        seedReset(moved.id, "old-address@example.com", "token-moved");
        const before = Option.getOrUndefined(MutableHashMap.get(passwordHashes, moved.id));

        const result = yield* redeem("token-moved", MutableHashMap.empty());

        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("PasswordResetError");
        expect(Option.getOrUndefined(MutableHashMap.get(passwordHashes, moved.id))).toBe(before);
        expect(MutableHashMap.has(resetTokens, sha256Hex("token-moved"))).toBe(false);
      }),
    );
  });
});
