import { memoryUserUpdates } from "./testing/MemoryStores.ts";
import { type DeviceAuthorizationRecord, DeviceAuthorizationStore } from "./DeviceAuthorization.ts";
import { sha256Hex } from "./testing/Sha256.ts";
import { assert, describe, expect, beforeEach } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as TestClock from "effect/testing/TestClock";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Order from "effect/Order";
import * as Result from "effect/Result";
import * as Array from "effect/Array";
import * as Option from "effect/Option";
import * as Predicate from "effect/Predicate";
import * as Record from "effect/Record";
import * as PlatformCrypto from "./PlatformCrypto.ts";
import {
  AdminUserStore,
  isAdmin,
  isBanned,
  type AdminConfig,
  type AdminService,
  type ListUsersQuery,
} from "./Admin.ts";
import * as Admin from "./Admin.ts";
import * as Ladder from "./Ladder.ts";
import { Hooks, makePlugin, type ImpersonationEvent } from "./Hooks.ts";
import { AuthError } from "./Errors.ts";
import {
  IdentifierStore,
  makeIdentifier,
  memoryIdentifierStore,
  type Identifier,
} from "./Identifier.ts";
import { PasswordHasher } from "./password/Password.ts";
import { make, SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import { type NewUserIdentifier, UserStore } from "./UserStore.ts";
import type { Attributes, Session, SessionConfig, User } from "./Types.ts";
import { UserServiceStore } from "./User.ts";
import {
  memoryApiKeyStore,
  memoryDeviceAuthorizationStore,
  memoryOidcConsentStore,
  memoryOidcTokenStore,
  memorySessionStore,
} from "./testing/MemoryStores.ts";
import { ApiKeyStore, type ApiKey } from "./ApiKey.ts";
import {
  OidcConsentStore,
  OidcTokenStore,
  type OidcConsent,
  type OidcToken,
} from "./OidcProvider.ts";
import type { SessionAttributesUpdate, SessionTouch } from "./SessionStore.ts";
import { MultiFactorStore, type MultiFactorRecord } from "./multifactor/MultiFactor.ts";
import { memoryMultiFactorStore } from "./testing/MemoryStores.ts";

const users = MutableHashMap.empty<string, User>();
const sessions = MutableHashMap.empty<string, Session>();
const identifiers = MutableHashMap.empty<string, Identifier>();
const passwordHashes = MutableHashMap.empty<string, string>();
/** The `identifier` each `createUser` call was given. */
const createdWith: Array<Option.Option<NewUserIdentifier>> = [];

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

const getUser = (userId: string) => Effect.sync(() => MutableHashMap.get(users, userId));

// Session's UserStore (used by SessionService.validateSession)
const sessionUserStore = {
  get: getUser,
};

const userServiceStore = {
  get: getUser,

  // The services write through the targeted updates: a whole-record write
  // from a read would undo a concurrent ban or role change.
  update: (user: User) => Effect.die(`unexpected whole-record write of ${user.id}`),

  ...memoryUserUpdates(users),
  delete: (userId: string) =>
    Effect.sync(() => {
      MutableHashMap.remove(users, userId);
    }),
};

/** Earliest email identifier value for a user, mirroring how a SQL store
 * would resolve the email-of-record from its identifier records. */
const emailOf = (userId: string): string =>
  Array.sort(
    globalThis.Array.from(MutableHashMap.values(identifiers)).filter(
      (identifier) => identifier.userId === userId && identifier.type === "email",
    ),
    Order.mapInput(Order.Number, (identifier: Identifier) =>
      DateTime.toEpochMillis(identifier.createdAt),
    ),
  )[0]?.value ?? "";

/** `localeCompare` as an `Order`. */
const localeOrder = Order.make<string>((left, right) => {
  const localeCompareValue = left.localeCompare(right);
  return localeCompareValue < 0 ? -1 : localeCompareValue > 0 ? 1 : 0;
});

const adminUserStore = {
  listUsers: (query: ListUsersQuery) =>
    Effect.sync(() => {
      const search = query.searchEmail?.toLowerCase();
      const matching = Array.sort(
        globalThis.Array.from(MutableHashMap.values(users)).filter((user) =>
          search ? emailOf(user.id).toLowerCase().includes(search) : true,
        ),
        Order.mapInput(localeOrder, (user: User) => emailOf(user.id)),
      );
      const offset = query.offset ?? 0;
      const limit = query.limit ?? matching.length;
      return { users: matching.slice(offset, offset + limit), total: matching.length };
    }),

  createUser: (input: {
    name?: string;
    image?: string;
    attributes?: Attributes;
    readonly identifier?: NewUserIdentifier;
  }) =>
    Effect.sync(() => {
      createdWith.push(Option.fromUndefinedOr(input.identifier));
      const id = `user-${MutableHashMap.size(users) + 1}`;
      const user: User = {
        id,
        name: input.name,
        image: input.image,
        createdAt: DateTime.nowUnsafe(),
        updatedAt: DateTime.nowUnsafe(),
        attributes: input.attributes ?? {},
      };
      MutableHashMap.set(users, id, user);
      return { user, created: true };
    }),

  setPasswordHash: (userId: string, hash: string) =>
    Effect.sync(() => {
      MutableHashMap.set(passwordHashes, userId, hash);
    }),
};

const identifierStore = memoryIdentifierStore(identifiers);

/** Fast test-only password hasher (not cryptographically secure). */
const testHasher: typeof PasswordHasher.Service = {
  algorithm: "test",
  hash: (password: string) =>
    Effect.succeed({ hash: `test$${password}`, algorithm: "test" as const }),
  verify: (password: string, hash: string) => Effect.succeed(hash === `test$${password}`),
};

const sessionConfig: SessionConfig = {
  sessionExpiresIn: {
    activePeriod: 1000 * 60 * 60 * 24,
    idlePeriod: 1000 * 60 * 60 * 12,
  },
};

const makeTestContext = async (
  hooksLayer: Layer.Layer<Hooks> = Hooks.Default,
  store: typeof AdminUserStore.Service = adminUserStore,
) => {
  const sessionManager = await Effect.runPromise(
    Effect.provide(
      make(sessionConfig),
      Context.merge(
        Context.merge(
          Context.make(SessionStore, sessionStore),
          Context.make(UserStore, sessionUserStore),
        ),
        PlatformCrypto.context(),
      ),
    ).pipe(Effect.provide(hooksLayer)),
  );

  return Context.make(SessionService, sessionManager).pipe(
    Context.add(SessionStore, sessionStore),
    Context.add(UserStore, sessionUserStore),
    Context.add(UserServiceStore, userServiceStore),
    Context.add(AdminUserStore, store),
    Context.add(IdentifierStore, identifierStore),
    Context.add(PasswordHasher, testHasher),
    Context.merge(PlatformCrypto.context()),
  );
};

const seedUser = (id: string, email: string, attributes: Attributes = {}): User => {
  const user: User = {
    id,
    createdAt: DateTime.nowUnsafe(),
    updatedAt: DateTime.nowUnsafe(),
    attributes,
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
  return user;
};

/** A plain, current session for `user`, as the actor's own sign-in would hold. */
const sessionOf = (user: User, attributes: Attributes = {}): Session => {
  const now = DateTime.nowUnsafe();
  return {
    id: sha256Hex(`token-${user.id}`),
    userId: user.id,
    expiresAt: DateTime.add(now, { hours: 1 }),
    createdAt: now,
    lastActivityAt: now,
    attributes,
  };
};

/** Each outcome failed with `AdminError`. */
const expectAdminErrors = (
  outcomes: ReadonlyArray<Result.Result<unknown, { readonly _tag: string }>>,
) =>
  Array.forEach(outcomes, (outcome) => {
    assert(Result.isFailure(outcome));
    expect(outcome.failure._tag).toBe("AdminError");
  });

type TestContext = Awaited<ReturnType<typeof makeTestContext>>;

const runService = <A, E>(
  testContext: TestContext,
  config: AdminConfig,
  program: (
    service: typeof AdminService.Service,
  ) => Effect.Effect<
    A,
    E,
    UserServiceStore | AdminUserStore | SessionService | Hooks | IdentifierStore | PasswordHasher
  >,
) =>
  Effect.provide(
    Effect.gen(function* () {
      const service = yield* Admin.make(config);
      return yield* program(service);
    }),
    testContext,
  ).pipe(Effect.provide(Hooks.Default));

/** A TOTP enrolment for `userId`, verified or pending. */
const enrolment = (userId: string, verified: boolean): MultiFactorRecord => ({
  userId,
  secret: "JBSWY3DPEHPK3PXP",
  backupCodes: [],
  verified,
  createdAt: DateTime.makeUnsafe(0),
});

describe("AdminService", () => {
  beforeEach(() => {
    MutableHashMap.clear(users);
    MutableHashMap.clear(sessions);
    MutableHashMap.clear(identifiers);
    MutableHashMap.clear(passwordHashes);
    createdWith.length = 0;
  });

  it.effect("rejects non-admin actors on every method", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const regular = seedUser("user-1", "user@example.com");
      seedUser("user-2", "other@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const list = yield* Effect.result(service.listUsers(regular));
          const setRole = yield* Effect.result(service.setRole(regular, "user-2", "admin"));
          const ban = yield* Effect.result(service.banUser(regular, "user-2"));
          const remove = yield* Effect.result(service.removeUser(regular, "user-2"));
          const revoke = yield* Effect.result(service.revokeUserSessions(regular, "user-2"));
          const impersonate = yield* Effect.result(
            service.impersonateUser(regular, "user-2", sessionOf(regular)),
          );
          const createUser = yield* Effect.result(
            service.createUser(regular, { email: "new@example.com" }),
          );
          const setPassword = yield* Effect.result(
            service.setUserPassword(regular, "user-2", "newpass"),
          );
          const listSessions = yield* Effect.result(service.listUserSessions(regular, "user-2"));

          return {
            list,
            setRole,
            ban,
            remove,
            revoke,
            impersonate,
            createUser,
            setPassword,
            listSessions,
          };
        }),
      );

      Array.forEach(Record.values(result), (outcome) => {
        expect(outcome._tag).toBe("Failure");
        assert(Predicate.isTagged(outcome, "Failure"));
        expect(outcome.failure._tag).toBe("AdminError");
      });
    }),
  );

  it.effect("grants admin via attributes.role, adminRoles, and adminUserIds", () =>
    Effect.gen(function* () {
      const roleAdmin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      const superuser = seedUser("super-1", "super@example.com", { role: "superuser" });
      const byId = seedUser("root-1", "root@example.com");

      expect(isAdmin(roleAdmin)).toBe(true);
      expect(isAdmin(superuser)).toBe(false);
      expect(isAdmin(superuser, { adminRoles: ["superuser"] })).toBe(true);
      expect(isAdmin(byId)).toBe(false);
      expect(isAdmin(byId, { adminUserIds: ["root-1"] })).toBe(true);

      const testContext = yield* Effect.promise(() => makeTestContext());
      const listed = yield* runService(testContext, { adminUserIds: ["root-1"] }, (service) =>
        service.listUsers(byId),
      );
      expect(listed.total).toBe(3);
    }),
  );

  it.effect("answers isAdmin under its own config, the rule the HTTP admin gates ask", () =>
    Effect.gen(function* () {
      const roleAdmin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      const superuser = seedUser("super-1", "super@example.com", { role: "superuser" });
      const byId = seedUser("root-1", "root@example.com");

      const testContext = yield* Effect.promise(() => makeTestContext());
      const answers = yield* runService(
        testContext,
        { adminRoles: ["superuser"], adminUserIds: ["root-1"] },
        (service) =>
          Effect.succeed([roleAdmin, superuser, byId].map((user) => service.isAdmin(user))),
      );
      expect(answers).toEqual([false, true, true]);
      const defaults = yield* runService(testContext, {}, (service) =>
        Effect.succeed([roleAdmin, superuser, byId].map((user) => service.isAdmin(user))),
      );
      expect(defaults).toEqual([true, false, false]);
    }),
  );

  it.effect("under requireSecondFactor, refuses an admin with no verified second factor", () =>
    Effect.gen(function* () {
      const enrolled = seedUser("admin-1", "admin@example.com", { role: "admin" });
      const pending = seedUser("admin-2", "pending@example.com", { role: "admin" });
      const none = seedUser("admin-3", "none@example.com", { role: "admin" });
      const regular = seedUser("user-1", "user@example.com");
      const records = MutableHashMap.make(
        ["admin-1", enrolment("admin-1", true)],
        ["admin-2", enrolment("admin-2", false)],
      );

      const testContext = yield* Effect.promise(() => makeTestContext());
      const outcomes = yield* Effect.gen(function* () {
        const service = yield* Admin.make({ requireSecondFactor: true });

        return {
          admins: yield* Effect.forEach(
            [enrolled, pending, none, regular],
            (actor) => Effect.result(service.requireAdmin(actor)),
            { concurrency: 1 },
          ),
          listed: yield* Effect.result(service.listUsers(none)),
          isAdmin: service.isAdmin(none),
        };
      }).pipe(
        Effect.provideService(MultiFactorStore, memoryMultiFactorStore(records)),
        Effect.provide(testContext),
        Effect.provide(Hooks.Default),
      );

      const codes = outcomes.admins.map((outcome) =>
        Result.match(outcome, {
          onSuccess: () => "allowed",
          onFailure: (error) =>
            Predicate.isTagged(error, "AdminError") ? (error.code ?? "not-admin") : error._tag,
        }),
      );
      expect(codes).toStrictEqual([
        "allowed",
        "SECOND_FACTOR_REQUIRED",
        "SECOND_FACTOR_REQUIRED",
        "not-admin",
      ]);
      // Every method gates on it; `isAdmin` stays the role rule.
      assert(Result.isFailure(outcomes.listed));
      expect(outcomes.listed.failure).toMatchObject({ code: "SECOND_FACTOR_REQUIRED" });
      expect(outcomes.isAdmin).toBe(true);
    }),
  );

  it.effect("counts the factor hasSecondFactor reports, and dies without any way to check", () =>
    Effect.gen(function* () {
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      const testContext = yield* Effect.promise(() => makeTestContext());
      const viaOverride = yield* runService(
        testContext,
        {
          requireSecondFactor: true,
          hasSecondFactor: (user) => Effect.succeed(user.id === "admin-1"),
        },
        (service) => Effect.result(service.requireAdmin(admin)),
      );
      expect(Result.isSuccess(viaOverride)).toBe(true);

      const unbuildable = yield* Effect.exit(
        Effect.provide(Admin.make({ requireSecondFactor: true }), testContext).pipe(
          Effect.provide(Hooks.Default),
        ),
      );
      expect(unbuildable._tag).toBe("Failure");
    }),
  );

  it.effect("sets a user's role via attributes.role", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com", { theme: "dark" });

      const updated = yield* runService(testContext, {}, (service) =>
        service.setRole(admin, "user-1", "admin"),
      );

      expect(updated.attributes["role"]).toBe("admin");
      expect(updated.attributes["theme"]).toBe("dark");
      const stored = Option.getOrUndefined(MutableHashMap.get(users, "user-1"));
      assert(stored !== undefined, "user-1 is seeded");
      expect(isAdmin(stored)).toBe(true);
    }),
  );

  it.effect("refuses a role off the configured ladder, writing nothing", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com", { role: "user" });
      const roles = Ladder.make(["user", "moderator", "admin"]);

      const refused = yield* runService(testContext, { roles }, (service) =>
        Effect.flip(service.setRole(admin, "user-1", "superadmin")),
      );
      expect(refused._tag).toBe("AdminError");
      expect(Option.getOrUndefined(MutableHashMap.get(users, "user-1"))?.attributes["role"]).toBe(
        "user",
      );

      const promoted = yield* runService(testContext, { roles }, (service) =>
        service.setRole(admin, "user-1", "moderator"),
      );
      expect(promoted.attributes["role"]).toBe("moderator");
    }),
  );

  it("checks createUser's role whichever door it comes in by", async () => {
    const testContext = await makeTestContext();
    const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
    const roles = Ladder.make(["user", "admin"]);

    await Array.reduce(
      [
        { email: "a@example.com", role: "root" },
        { email: "b@example.com", attributes: { role: "root" } },
        { email: "c@example.com", attributes: { role: 7 } },
      ],
      Promise.resolve(),
      async (previous, input) => {
        await previous;
        const refused = await Effect.runPromise(
          runService(testContext, { roles }, (service) =>
            Effect.flip(service.createUser(admin, input)),
          ),
        );
        expect(refused._tag, input.email).toBe("AdminError");
      },
    );
  });

  it.effect("bans a user, revokes their sessions, and blocks re-banning edge cases", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      const otherAdmin = seedUser("admin-2", "admin2@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const sessionManager = yield* SessionService;
          yield* sessionManager.createSession("user-1");
          yield* sessionManager.createSession("user-1");
          const sessionsBefore = MutableHashMap.size(sessions);

          const banned = yield* service.banUser(admin, "user-1", { reason: "Spamming" });
          const sessionsAfter = MutableHashMap.size(sessions);

          const banSelf = yield* Effect.result(service.banUser(admin, "admin-1"));
          const banAdmin = yield* Effect.result(service.banUser(admin, otherAdmin.id));

          return { sessionsBefore, banned, sessionsAfter, banSelf, banAdmin };
        }),
      );

      expect(result.sessionsBefore).toBe(2);
      expect(result.sessionsAfter).toBe(0);
      expect(result.banned.attributes["banned"]).toBe(true);
      expect(result.banned.attributes["banReason"]).toBe("Spamming");
      expect(result.banned.attributes["banExpires"]).toBeUndefined();
      expect(yield* isBanned(result.banned)).toBe(true);
      expect(result.banSelf._tag).toBe("Failure");
      expect(result.banAdmin._tag).toBe("Failure");
      const storedAdmin = Option.getOrUndefined(MutableHashMap.get(users, "admin-2"));
      assert(storedAdmin !== undefined, "admin-2 is seeded");
      expect(yield* isBanned(storedAdmin)).toBe(false);
    }),
  );

  it.effect("applies the default ban reason and defaultBanExpiresIn", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const banned = yield* runService(
        testContext,
        { defaultBanExpiresIn: 60 * 60 * 1000 },
        (service) => service.banUser(admin, "user-1"),
      );

      expect(banned.attributes["banReason"]).toBe("No reason");
      const banExpires = banned.attributes["banExpires"];
      assert(Predicate.isNumber(banExpires));
      expect(banExpires).toBeGreaterThan(DateTime.toEpochMillis(yield* DateTime.now));
      expect(yield* isBanned(banned)).toBe(true);
    }),
  );

  it.effect("reads ban expiry from the Clock, so TestClock decides when a ban lapses", () =>
    Effect.gen(function* () {
      const user: User = {
        id: "user-clock",
        createdAt: DateTime.makeUnsafe(0),
        updatedAt: DateTime.makeUnsafe(0),
        attributes: { banned: true, banExpires: 10_000 },
      };
      const result = yield* Effect.gen(function* () {
        yield* TestClock.setTime(9_999);
        const before = yield* isBanned(user);
        yield* TestClock.setTime(10_000);
        const at = yield* isBanned(user);

        return { before, at };
      }).pipe(Effect.provide(TestClock.layer()));
      expect(result).toEqual({ before: true, at: false });
    }),
  );

  it.effect("treats an expired ban as not banned and unbans cleanly", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const expired = yield* service.banUser(admin, "user-1", { expiresIn: -1000 });
          const bannedWhileExpired = yield* isBanned(expired);

          const permanent = yield* service.banUser(admin, "user-1");
          const bannedPermanent = yield* isBanned(permanent);

          const unbanned = yield* service.unbanUser(admin, "user-1");

          return { bannedWhileExpired, bannedPermanent, unbanned };
        }),
      );

      expect(result.bannedWhileExpired).toBe(false);
      expect(result.bannedPermanent).toBe(true);
      expect(result.unbanned.attributes["banned"]).toBe(false);
      expect(result.unbanned.attributes["banReason"]).toBeUndefined();
      expect(result.unbanned.attributes["banExpires"]).toBeUndefined();
      expect(yield* isBanned(result.unbanned)).toBe(false);
    }),
  );

  it.effect("SessionService refuses a banned user's sessions with no plugin wired", () =>
    Effect.gen(function* () {
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");
      const testContext = yield* Effect.promise(() => makeTestContext());

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* Admin.make({});
          const sessionManager = yield* SessionService;

          // A session minted before the ban, kept out of the ban's revocation
          // by stashing its record, stands for one a store failed to delete.
          const before = yield* sessionManager.createSession("user-1");
          yield* service.banUser(admin, "user-1");
          const revoked = yield* Effect.result(sessionManager.validateSession(before.token));
          MutableHashMap.set(sessions, before.session.id, before.session);
          const blocked = yield* Effect.result(sessionManager.validateSession(before.token));
          const refusedCreate = yield* Effect.result(sessionManager.createSession("user-1"));

          yield* service.unbanUser(admin, "user-1");
          const allowed = yield* sessionManager.validateSession(before.token);

          // A ban that has already lapsed does not block anything.
          yield* service.banUser(admin, "user-1", { expiresIn: -1000 });
          const lapsedSession = yield* sessionManager.createSession("user-1");
          const lapsed = yield* Effect.result(sessionManager.validateSession(lapsedSession.token));

          return { revoked, blocked, refusedCreate, allowed, lapsed };
        }),
        testContext,
      ).pipe(Effect.provide(Hooks.Default));

      assert(Result.isFailure(result.revoked));
      expect(result.revoked.failure._tag).toBe("SessionNotFoundError");
      assert(Result.isFailure(result.blocked));
      expect(result.blocked.failure._tag).toBe("UserBannedError");
      expect(result.blocked.failure.message).toBe("Your account has been suspended");
      assert(Result.isFailure(result.refusedCreate));
      expect(result.refusedCreate.failure._tag).toBe("UserBannedError");
      expect(result.allowed.user.id).toBe("user-1");
      expect(result.lapsed._tag).toBe("Success");
    }),
  );

  it.effect(
    "a ban revokes the user's API keys, OIDC tokens and consents and approved device grants, and no one else's",
    () =>
      Effect.gen(function* () {
        const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
        seedUser("user-1", "user@example.com");
        seedUser("user-2", "other@example.com");
        const keys = MutableHashMap.empty<string, ApiKey>();
        const tokens = MutableHashMap.empty<string, OidcToken>();
        const consents = MutableHashMap.empty<string, OidcConsent>();
        const apiKeyStore = memoryApiKeyStore(keys);
        const tokenStore = memoryOidcTokenStore(tokens);
        const consentStore = memoryOidcConsentStore(consents);
        const grants = MutableHashMap.empty<string, DeviceAuthorizationRecord>();
        const seedGrants = (userId: string) => {
          MutableHashMap.set(grants, `device-${userId}`, {
            deviceCode: `device-${userId}`,
            userCode: `code-${userId}`,
            clientId: "client",
            scopes: [],
            status: "approved",
            userId,
            createdAt: DateTime.makeUnsafe(0),
            expiresAt: DateTime.makeUnsafe(4_102_444_800_000),
            lastPolledAt: DateTime.makeUnsafe(0),
            interval: 5,
          });
          MutableHashMap.set(keys, `key-${userId}`, {
            id: `key-${userId}`,
            start: "abcdef",
            keyHash: `hash-${userId}`,
            userId,
            enabled: true,
            metadata: {},
            createdAt: DateTime.makeUnsafe(0),
            updatedAt: DateTime.makeUnsafe(0),
          });
          MutableHashMap.set(tokens, `token-${userId}`, {
            tokenHash: `token-${userId}`,
            kind: "refresh",
            clientId: "client",
            userId,
            scopes: ["openid"],
            expiresAt: DateTime.makeUnsafe(4_102_444_800_000),
            createdAt: DateTime.makeUnsafe(0),
          });
          return consentStore.upsert({
            userId,
            clientId: "client",
            scopes: ["openid"],
            createdAt: DateTime.makeUnsafe(0),
            updatedAt: DateTime.makeUnsafe(0),
          });
        };
        yield* seedGrants("user-1");
        yield* seedGrants("user-2");
        const testContext = (yield* Effect.promise(() => makeTestContext())).pipe(
          Context.add(ApiKeyStore, apiKeyStore),
          Context.add(OidcTokenStore, tokenStore),
          Context.add(OidcConsentStore, consentStore),
          Context.add(DeviceAuthorizationStore, memoryDeviceAuthorizationStore(grants)),
        );

        yield* Effect.provide(
          Effect.gen(function* () {
            const service = yield* Admin.make({});
            yield* service.banUser(admin, "user-1");
          }),
          testContext,
        ).pipe(Effect.provide(Hooks.Default));

        expect(Array.fromIterable(MutableHashMap.keys(keys))).toEqual(["key-user-2"]);
        expect(Array.fromIterable(MutableHashMap.keys(tokens))).toEqual(["token-user-2"]);
        expect(Option.isNone(yield* consentStore.get("user-1", "client"))).toBe(true);
        expect(Option.isNone(yield* consentStore.get("user-2", "client"))).toBe(false);
        expect(Array.fromIterable(MutableHashMap.keys(grants))).toEqual(["device-user-2"]);
      }),
  );

  it.effect("removes a user along with their sessions, but never the actor", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const sessionManager = yield* SessionService;
          yield* sessionManager.createSession("user-1");

          const removeSelf = yield* Effect.result(service.removeUser(admin, "admin-1"));
          yield* service.removeUser(admin, "user-1");

          return { removeSelf };
        }),
      );

      expect(result.removeSelf._tag).toBe("Failure");
      expect(MutableHashMap.has(users, "admin-1")).toBe(true);
      expect(MutableHashMap.has(users, "user-1")).toBe(false);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it.effect("revokes a user's sessions without touching others", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");
      seedUser("user-2", "user2@example.com");

      yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const sessionManager = yield* SessionService;
          yield* sessionManager.createSession("user-1");
          yield* sessionManager.createSession("user-2");
          yield* service.revokeUserSessions(admin, "user-1");
        }),
      );

      const remaining = globalThis.Array.from(MutableHashMap.values(sessions));
      expect(remaining).toHaveLength(1);
      const [session] = remaining;
      assert(session !== undefined);
      expect(session.userId).toBe("user-2");
    }),
  );

  it.effect("creates impersonation sessions with the expected attributes", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const before = DateTime.toEpochMillis(yield* DateTime.now);
      const { session, token } = yield* runService(
        testContext,
        { impersonationSessionDuration: 15 * 60 * 1000 },
        (service) => service.impersonateUser(admin, "user-1", sessionOf(admin)),
      );
      // The record carries the stored id; the token travels beside it.
      expect(session.id).toBe(sha256Hex(token));

      expect(session.userId).toBe("user-1");
      expect(session.attributes["impersonatedBy"]).toBe("admin-1");
      const impersonationExpiresAt = session.attributes["impersonationExpiresAt"];
      assert(Predicate.isNumber(impersonationExpiresAt));
      expect(impersonationExpiresAt).toBeGreaterThanOrEqual(before + 15 * 60 * 1000);
      // The session itself ends at the deadline, not at the normal lifetime.
      expect(DateTime.toEpochMillis(session.expiresAt)).toBe(impersonationExpiresAt);
      expect(MutableHashMap.has(sessions, session.id)).toBe(true);

      const missingTarget = yield* runService(testContext, {}, (service) =>
        Effect.result(service.impersonateUser(admin, "ghost", sessionOf(admin))),
      );
      expect(missingTarget._tag).toBe("Failure");
      assert(Result.isFailure(missingTarget));
      expect(missingTarget.failure._tag).toBe("UserNotFoundError");
    }),
  );

  it.effect("ends an impersonation with the administrator's own session", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const outcome = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const sessionService = yield* SessionService;
          const own = yield* sessionService.createSession(admin.id);
          const impersonation = yield* service.impersonateUser(admin, "user-1", own.session);
          expect(impersonation.session.attributes["impersonatorSessionId"]).toBe(own.session.id);
          const during = yield* sessionService.validateSession(impersonation.token);
          // The admin signs out of their own session.
          yield* sessionService.invalidateSession(own.token);
          const after = yield* Effect.flip(sessionService.validateSession(impersonation.token));

          return { impersonation, during, after };
        }),
      );
      expect(outcome.during.session.userId).toBe("user-1");
      expect(outcome.after._tag).toBe("SessionExpiredError");
      expect(MutableHashMap.has(sessions, outcome.impersonation.session.id)).toBe(false);
    }),
  );

  it.effect("ends an impersonation when the administrator is demoted", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      const root = seedUser("root", "root@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const after = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const sessionService = yield* SessionService;
          const own = yield* sessionService.createSession(admin.id);
          const impersonation = yield* service.impersonateUser(admin, "user-1", own.session);
          yield* service.setRole(root, admin.id, "user");
          return yield* Effect.flip(sessionService.validateSession(impersonation.token));
        }),
      );
      expect(after._tag).toBe("SessionExpiredError");
    }),
  );

  it.effect("keeps the impersonation marks whatever setSessionAttributes is given", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const kept = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const sessionService = yield* SessionService;
          const own = yield* sessionService.createSession(admin.id);
          const { session } = yield* service.impersonateUser(admin, "user-1", own.session);
          return yield* sessionService.setSessionAttributes(session.id, {
            impersonatedBy: "someone-else",
            impersonationExpiresAt: Number.MAX_SAFE_INTEGER,
            impersonatorSessionId: "forged",
            theme: "dark",
          });
        }),
      );
      expect(kept.attributes["impersonatedBy"]).toBe("admin-1");
      expect(kept.attributes["impersonationExpiresAt"]).not.toBe(Number.MAX_SAFE_INTEGER);
      expect(kept.attributes["impersonatorSessionId"]).not.toBe("forged");
      expect(kept.attributes["theme"]).toBe("dark");
    }),
  );

  it.effect("refuses to impersonate an administrator unless allowImpersonatingAdmins is set", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("admin-2", "admin2@example.com", { role: "admin" });
      seedUser("root", "root@example.com");
      const config: AdminConfig = { adminUserIds: ["root"] };

      const refused = yield* runService(testContext, config, (service) =>
        Effect.all(
          {
            byRole: Effect.result(service.impersonateUser(admin, "admin-2", sessionOf(admin))),
            byId: Effect.result(service.impersonateUser(admin, "root", sessionOf(admin))),
          },
          { concurrency: 1 },
        ),
      );
      expectAdminErrors([refused.byRole, refused.byId]);
      expect(MutableHashMap.size(sessions)).toBe(0);

      const allowed = yield* runService(
        testContext,
        { ...config, allowImpersonatingAdmins: true },
        (service) => service.impersonateUser(admin, "admin-2", sessionOf(admin)),
      );
      expect(allowed.session.userId).toBe("admin-2");
    }),
  );

  it.effect("refuses nested impersonation and a session that is not the actor's", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      const other = seedUser("admin-2", "admin2@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const result = yield* runService(testContext, { allowImpersonatingAdmins: true }, (service) =>
        Effect.all(
          {
            nested: Effect.result(
              service.impersonateUser(
                admin,
                "user-1",
                sessionOf(admin, {
                  impersonatedBy: "admin-2",
                  impersonationExpiresAt: DateTime.toEpochMillis(DateTime.nowUnsafe()) + 1,
                }),
              ),
            ),
            foreign: Effect.result(service.impersonateUser(admin, "user-1", sessionOf(other))),
          },
          { concurrency: 1 },
        ),
      );
      expectAdminErrors([result.nested, result.foreign]);
      expect(MutableHashMap.size(sessions)).toBe(0);
    }),
  );

  it("fails the layer when impersonationSessionDuration is not finite and positive", async () => {
    const testContext = await makeTestContext();
    const exits = await Promise.all(
      [0, -1, Number.NaN, Number.POSITIVE_INFINITY].map((impersonationSessionDuration) =>
        Effect.runPromiseExit(
          Effect.provide(Admin.make({ impersonationSessionDuration }), testContext).pipe(
            Effect.provide(Hooks.Default),
          ),
        ),
      ),
    );
    expect(exits.map((exit) => exit._tag)).toEqual(["Failure", "Failure", "Failure", "Failure"]);
  });

  it.effect("emits hook events when an impersonation starts and stops", () =>
    Effect.gen(function* () {
      const events: Array<{ readonly kind: string; readonly event: ImpersonationEvent }> = [];
      const recording = makePlugin({
        afterImpersonationStart: Hooks.tap((event: ImpersonationEvent) =>
          Effect.sync(() => events.push({ kind: "start", event })),
        ),
        afterImpersonationStop: Hooks.tap((event: ImpersonationEvent) =>
          Effect.sync(() => events.push({ kind: "stop", event })),
        ),
      }).pipe(Layer.provide(Hooks.Default));
      const testContext = yield* Effect.promise(() => makeTestContext(recording));
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      const result = yield* Effect.provide(
        Effect.gen(function* () {
          const service = yield* Admin.make({});
          const issued = yield* service.impersonateUser(admin, "user-1", sessionOf(admin));
          const wrongToken = yield* Effect.result(
            service.stopImpersonating(issued.session, "not-the-token"),
          );
          const notImpersonation = yield* Effect.result(
            service.stopImpersonating(sessionOf(admin), "token-admin-1"),
          );
          yield* service.stopImpersonating(issued.session, issued.token);

          return { issued, wrongToken, notImpersonation };
        }),
        testContext,
      ).pipe(Effect.provide(recording));

      expectAdminErrors([result.wrongToken, result.notImpersonation]);
      const expected: ImpersonationEvent = {
        impersonatorId: "admin-1",
        userId: "user-1",
        sessionId: result.issued.session.id,
        expiresAt: result.issued.session.expiresAt,
      };
      expect(events).toEqual([
        { kind: "start", event: expected },
        { kind: "stop", event: expected },
      ]);
      // Stopping revoked the session.
      expect(MutableHashMap.has(sessions, result.issued.session.id)).toBe(false);
    }),
  );

  it.effect("createUser: creates a user with role, identifiers, and hashed password", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });

      const result = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          // Minimal: email only
          const minimal = yield* service.createUser(admin, { email: "alice@example.com" });

          // Full: role, password, and an extra identifier record
          const full = yield* service.createUser(admin, {
            email: "bob@example.com",
            emailVerified: true,
            name: "Bob",
            role: "moderator",
            password: "s3cr3t",
            attributes: { theme: "dark" },
            identifiers: [{ type: "username", value: "bobthemod" }],
          });

          return { minimal, full };
        }),
      );

      // Minimal user: the primary email identifier is claimed (unverified by default)
      const minimalEmail = globalThis.Array.from(MutableHashMap.values(identifiers)).find(
        (id) => id.type === "email" && id.value === "alice@example.com",
      );
      expect(minimalEmail?.userId).toBe(result.minimal.id);
      expect(minimalEmail?.verified).toBe(false);
      expect(result.minimal.attributes["role"]).toBeUndefined();
      expect(MutableHashMap.has(passwordHashes, result.minimal.id)).toBe(false);

      // Full user: role merged into attributes
      expect(result.full.name).toBe("Bob");
      expect(result.full.attributes["role"]).toBe("moderator");
      expect(result.full.attributes["theme"]).toBe("dark");

      // Password was hashed and stored
      expect(Option.getOrUndefined(MutableHashMap.get(passwordHashes, result.full.id))).toBe(
        "test$s3cr3t",
      );

      // Identifier records created: the primary email plus the extra username
      const idents = globalThis.Array.from(MutableHashMap.values(identifiers)).filter(
        (id) => id.userId === result.full.id,
      );
      expect(idents).toHaveLength(2);
      const emailIdent = idents.find((id) => id.type === "email");
      const usernameIdent = idents.find((id) => id.type === "username");
      expect(emailIdent?.value).toBe("bob@example.com");
      expect(emailIdent?.verified).toBe(true);
      expect(usernameIdent?.value).toBe("bobthemod");
      expect(usernameIdent?.verified).toBe(false);

      // The store was handed each primary address to create the user with.
      expect(createdWith).toEqual([
        Option.some({ type: "email", value: "alice@example.com", verified: false }),
        Option.some({
          type: "email",
          value: "bob@example.com",
          verified: true,
          verifiedAt: expect.objectContaining({ _tag: "Utc" }),
        }),
      ]);
    }),
  );

  it.effect("createUser: rejects an email already claimed by another user", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "taken@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.result(service.createUser(admin, { email: "taken@example.com" })),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("AdminError");
    }),
  );

  it.effect("createUser: normalises the primary email before it is created and claimed", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "taken@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const created = yield* service.createUser(admin, { email: "  Carol@Example.COM " });
          const duplicate = yield* Effect.result(
            service.createUser(admin, { email: "Taken@Example.com" }),
          );

          return { created, duplicate };
        }),
      );

      const claimed = globalThis.Array.from(MutableHashMap.values(identifiers)).find(
        (identifier) => identifier.userId === result.created.id,
      );
      expect(claimed?.value).toBe("carol@example.com");
      expect(createdWith[0]).toEqual(
        Option.some({ type: "email", value: "carol@example.com", verified: false }),
      );
      // A case variant of a held address is the same address.
      expect(result.duplicate._tag).toBe("Failure");
      assert(Result.isFailure(result.duplicate));
      expect(result.duplicate.failure._tag).toBe("AdminError");
    }),
  );

  it.effect("createUser: normalises each extra identifier for its type before it is claimed", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "taken@example.com");

      const result = yield* runService(
        testContext,
        { normalizePhoneNumber: (raw) => Effect.succeed(raw.replace(/[^+0-9]/g, "")) },
        (service) =>
          Effect.gen(function* () {
            const created = yield* service.createUser(admin, {
              email: "dana@example.com",
              identifiers: [
                { type: "email", value: "  Dana.Work@Example.COM " },
                { type: "username", value: " DanaD " },
                { type: "phone", value: " +61 (400) 000-000 " },
              ],
            });
            // A case variant of an address another user holds is that address.
            const duplicate = yield* Effect.result(
              service.createUser(admin, {
                email: "erin@example.com",
                identifiers: [{ type: "email", value: "Taken@Example.com" }],
              }),
            );

            return { created, duplicate };
          }),
      );

      const values = globalThis.Array.from(MutableHashMap.values(identifiers))
        .filter((identifier) => identifier.userId === result.created.id)
        .map((identifier) => [identifier.type, identifier.value]);
      expect(values).toEqual([
        ["email", "dana@example.com"],
        ["email", "dana.work@example.com"],
        ["username", "danad"],
        ["phone", "+61400000000"],
      ]);
      expect(result.duplicate._tag).toBe("Failure");
    }),
  );

  it.effect("createUser: a failing phone normaliser writes nothing", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      const usersBefore = MutableHashMap.size(users);

      const result = yield* runService(
        testContext,
        { normalizePhoneNumber: () => Effect.fail(new AuthError({ message: "not E.164" })) },
        (service) =>
          Effect.result(
            service.createUser(admin, {
              email: "frank@example.com",
              identifiers: [{ type: "phone", value: "not a number" }],
            }),
          ),
      );

      expect(result._tag).toBe("Failure");
      expect(MutableHashMap.size(users)).toBe(usersBefore);
      expect(
        globalThis.Array.from(MutableHashMap.values(identifiers)).some(
          (identifier) => identifier.value === "frank@example.com",
        ),
      ).toBe(false);
    }),
  );

  it.effect(
    "createUser: refuses when the store's writer returns the existing owner, and leaves the owner untouched",
    () =>
      Effect.gen(function* () {
        // A writer that finds or creates on the address: it returns the user who
        // already holds it and reports that it inserted nothing.
        const findOrCreateStore: typeof AdminUserStore.Service = {
          ...adminUserStore,
          createUser: (input) =>
            Effect.gen(function* () {
              const held =
                input.identifier === undefined
                  ? Option.none()
                  : yield* identifierStore.getByValue(
                      input.identifier.type,
                      input.identifier.value,
                    );
              const owner = Option.getOrUndefined(
                Option.flatMap(held, (identifier) => MutableHashMap.get(users, identifier.userId)),
              );
              if (owner !== undefined) return { user: owner, created: false };
              return yield* adminUserStore.createUser(input);
            }),
        };
        const testContext = yield* Effect.promise(() =>
          makeTestContext(Hooks.Default, findOrCreateStore),
        );
        const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
        const owner: User = {
          id: "owner",
          createdAt: yield* DateTime.now,
          updatedAt: yield* DateTime.now,
          attributes: {},
        };
        MutableHashMap.set(users, owner.id, owner);
        const ownerEmail = makeIdentifier({
          userId: owner.id,
          type: "email",
          value: "owner@example.com",
          verified: false,
          now: yield* DateTime.now,
        });
        MutableHashMap.set(identifiers, ownerEmail.id, ownerEmail);
        MutableHashMap.set(passwordHashes, owner.id, "owner-hash");

        const result = yield* runService(testContext, {}, (service) =>
          Effect.result(
            service.createUser(admin, {
              email: "owner@example.com",
              emailVerified: true,
              password: "attacker-password",
              identifiers: [{ type: "username", value: "attacker" }],
            }),
          ),
        );

        expect(result._tag).toBe("Failure");
        assert(Result.isFailure(result));
        expect(result.failure._tag).toBe("AdminError");
        // No password, no extra identifier, and the owner's address is still unverified.
        expect(Option.getOrUndefined(MutableHashMap.get(passwordHashes, owner.id))).toBe(
          "owner-hash",
        );
        expect(
          globalThis.Array.from(MutableHashMap.values(identifiers)).filter(
            (item) => item.userId === owner.id,
          ),
        ).toEqual([ownerEmail]);
        expect(
          globalThis.Array.from(MutableHashMap.values(identifiers)).some(
            (item) => item.value === "attacker",
          ),
        ).toBe(false);
      }),
  );

  it.effect("createUser: authorization failure for non-admin", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const regular = seedUser("user-1", "user@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.result(service.createUser(regular, { email: "new@example.com" })),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("AdminError");
    }),
  );

  it.effect("setUserPassword: admin resets a user's password without current-password check", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");

      yield* runService(testContext, {}, (service) =>
        service.setUserPassword(admin, "user-1", "newpassword"),
      );

      expect(Option.getOrUndefined(MutableHashMap.get(passwordHashes, "user-1"))).toBe(
        "test$newpassword",
      );
    }),
  );

  it.effect("setUserPassword: optionally revokes all user sessions after reset", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");
      seedUser("user-2", "user2@example.com");

      yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const sessionManager = yield* SessionService;
          yield* sessionManager.createSession("user-1");
          yield* sessionManager.createSession("user-1");
          yield* sessionManager.createSession("user-2");

          // Without revoke: sessions survive
          yield* service.setUserPassword(admin, "user-1", "pass1");
          const afterNoRevoke = MutableHashMap.size(sessions);

          // With revoke: user-1's sessions are revoked, user-2's remain
          yield* service.setUserPassword(admin, "user-1", "pass2", { revokeOtherSessions: true });

          return { afterNoRevoke };
        }),
      );

      expect(MutableHashMap.size(sessions)).toBe(1);
      const remaining = globalThis.Array.from(MutableHashMap.values(sessions));
      expect(remaining[0]?.userId).toBe("user-2");
    }),
  );

  it.effect("setUserPassword: fails with UserNotFoundError for unknown user", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });

      const result = yield* runService(testContext, {}, (service) =>
        Effect.result(service.setUserPassword(admin, "ghost", "pass")),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("UserNotFoundError");
    }),
  );

  it.effect("setUserPassword: authorization failure for non-admin", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const regular = seedUser("user-1", "user@example.com");
      seedUser("user-2", "other@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.result(service.setUserPassword(regular, "user-2", "pass")),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("AdminError");
    }),
  );

  it.live("listUserSessions: returns only non-expired sessions for the target user", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "user@example.com");
      seedUser("user-2", "user2@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const sessionManager = yield* SessionService;
          yield* sessionManager.createSession("user-1");
          yield* sessionManager.createSession("user-1");
          yield* sessionManager.createSession("user-2");

          // Inject an already-expired session directly into the store
          const expiredSession = {
            id: "expired-hash",
            userId: "user-1",
            expiresAt: DateTime.subtract(yield* DateTime.now, { milliseconds: 1000 }),
            createdAt: yield* DateTime.now,
            lastActivityAt: yield* DateTime.now,
            attributes: {},
          };
          MutableHashMap.set(sessions, "expired-hash", expiredSession);

          return yield* service.listUserSessions(admin, "user-1");
        }),
      );

      // Only non-expired sessions for user-1 are returned
      expect(result.length).toBe(2);
      expect(result.every((state) => state.userId === "user-1")).toBe(true);
      expect(
        result.every(
          (state) =>
            DateTime.toEpochMillis(state.expiresAt) > DateTime.toEpochMillis(DateTime.nowUnsafe()),
        ),
      ).toBe(true);
    }),
  );

  it.effect("listUserSessions: authorization failure for non-admin", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const regular = seedUser("user-1", "user@example.com");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.result(service.listUserSessions(regular, "user-1")),
      );

      expect(result._tag).toBe("Failure");
      assert(Result.isFailure(result));
      expect(result.failure._tag).toBe("AdminError");
    }),
  );

  it.effect("lists users with pagination and email search", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "alice@example.com");
      seedUser("user-2", "bob@example.com");
      seedUser("user-3", "carol@example.com");
      seedUser("user-4", "dave@other.org");

      const result = yield* runService(testContext, {}, (service) =>
        Effect.gen(function* () {
          const all = yield* service.listUsers(admin);
          const page = yield* service.listUsers(admin, { limit: 2, offset: 1 });
          const searched = yield* service.listUsers(admin, { searchEmail: "example.com" });
          const searchedPage = yield* service.listUsers(admin, {
            searchEmail: "example.com",
            limit: 1,
            offset: 3,
          });

          return { all, page, searched, searchedPage };
        }),
      );

      expect(result.all.total).toBe(5);
      expect(result.all.users).toHaveLength(5);
      // Store sorts by email: admin, alice, bob, carol, dave
      expect(result.page.users.map((user) => emailOf(user.id))).toEqual([
        "alice@example.com",
        "bob@example.com",
      ]);
      expect(result.page.total).toBe(5);
      expect(result.searched.total).toBe(4);
      expect(result.searched.users.every((user) => emailOf(user.id).endsWith("example.com"))).toBe(
        true,
      );
      expect(result.searchedPage.users.map((user) => emailOf(user.id))).toEqual([
        "carol@example.com",
      ]);
      expect(result.searchedPage.total).toBe(4);
    }),
  );

  it.effect("caps a listing at maxListLimit, with or without a limit", () =>
    Effect.gen(function* () {
      const testContext = yield* Effect.promise(() => makeTestContext());
      const admin = seedUser("admin-1", "admin@example.com", { role: "admin" });
      seedUser("user-1", "alice@example.com");
      seedUser("user-2", "bob@example.com");

      const result = yield* runService(testContext, { maxListLimit: 2 }, (service) =>
        Effect.all(
          {
            unlimited: service.listUsers(admin),
            greedy: service.listUsers(admin, { limit: 1000 }),
            small: service.listUsers(admin, { limit: 1 }),
          },
          { concurrency: 1 },
        ),
      );

      expect(result.unlimited.users).toHaveLength(2);
      expect(result.unlimited.total).toBe(3);
      expect(result.greedy.users).toHaveLength(2);
      expect(result.small.users).toHaveLength(1);
    }),
  );
});
