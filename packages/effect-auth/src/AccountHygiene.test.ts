import { describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as MutableHashMap from "effect/MutableHashMap";
import * as Option from "effect/Option";
import * as Schedule from "effect/Schedule";
import * as TestClock from "effect/testing/TestClock";
import { AccountActivityStore } from "./AccountActivityStore.ts";
import { AccountHygieneService, IDLE_BAN_REASON } from "./AccountHygiene.ts";
import { AdminService, AdminUserStore } from "./Admin.ts";
import { ApiKeyStore } from "./ApiKey.ts";
import { Hooks } from "./Hooks.ts";
import { IdentifierStore, memoryIdentifierStore } from "./Identifier.ts";
import { PasswordHasher } from "./password/Password.ts";
import { ReauthenticationService } from "./ReauthenticationService.ts";
import { stampAuthentication } from "./Reauthentication.ts";
import { SessionService } from "./SessionService.ts";
import { SessionStore } from "./SessionStore.ts";
import {
  memoryAccountActivityStore,
  memoryApiKeyStore,
  memorySessionStore,
  memoryUserServiceStore,
  memoryUserStore,
  memoryUserTable,
} from "./testing/MemoryStores.ts";
import { defaultSessionConfig } from "./testing/ServiceLayers.ts";
import { testCryptoLayer } from "./testing/TestCrypto.ts";
import { fixtureEpoch, fixtureUser } from "./testing/Users.ts";
import type * as Types from "./Types.ts";
import { UserServiceStore } from "./User.ts";
import { UserStore } from "./UserStore.ts";
import { PHISHING_RESISTANT_ONLY_ATTRIBUTE, ROLE_REVALIDATE_BY_ATTRIBUTE } from "./UserStanding.ts";

const DAY = 24 * 60 * 60 * 1000;

const at = (millis: number): DateTime.Utc => DateTime.makeUnsafe(millis);

/** An attribute of the user `found` holds, `None` when there is no user. */
const attributeOf = (found: Option.Option<Types.User>, key: string) =>
  Option.map(found, (user) => user.attributes[key]);

const unused = (name: string) => () => Effect.die(`unexpected AdminUserStore.${name}`);

/** Every store over one user table, with `SessionService`, `AdminService` and the sweep's store. */
const stack = (users: ReadonlyArray<Types.User>) => {
  const table = memoryUserTable();
  users.forEach((user) => MutableHashMap.set(table.users, user.id, user));
  const stores = Layer.mergeAll(
    Layer.succeed(UserStore, memoryUserStore(table)),
    Layer.succeed(UserServiceStore, memoryUserServiceStore(table)),
    Layer.succeed(SessionStore, memorySessionStore()),
    Layer.succeed(AccountActivityStore, memoryAccountActivityStore(table)),
    Layer.succeed(ApiKeyStore, memoryApiKeyStore()),
    Layer.succeed(IdentifierStore, memoryIdentifierStore()),
    Layer.succeed(AdminUserStore, {
      listUsers: unused("listUsers"),
      createUser: unused("createUser"),
      setPasswordHash: unused("setPasswordHash"),
    }),
    PasswordHasher.layer({ iterations: 1 }),
    Hooks.Unthrottled,
    testCryptoLayer,
    TestClock.layer(),
  );
  const sessions = SessionService.layer(defaultSessionConfig).pipe(Layer.provideMerge(stores));
  return sessions;
};

const withAdmin =
  (config: Parameters<typeof AdminService.layer>[0]) =>
  <ROut, E>(base: Layer.Layer<ROut, E>) =>
    AdminService.layer(config).pipe(Layer.provideMerge(base));

const run = <A, E>(
  users: ReadonlyArray<Types.User>,
  program: Effect.Effect<
    A,
    E,
    SessionService | SessionStore | AccountActivityStore | UserServiceStore | ApiKeyStore
  >,
) => program.pipe(Effect.provide(stack(users)));

const signedInWith = (methods: ReadonlyArray<"password" | "passkey" | "totp">) =>
  stampAuthentication({}, methods);

describe("phishing-resistant-only accounts", () => {
  const strict = fixtureUser({ attributes: { [PHISHING_RESISTANT_ONLY_ATTRIBUTE]: true } });

  it.effect("get a session only from a passkey", () =>
    Effect.gen(function* () {
      const outcome = yield* run(
        [strict],
        Effect.gen(function* () {
          const sessions = yield* SessionService;
          const password = yield* Effect.flip(
            sessions.createSession(strict.id, signedInWith(["password"])),
          );
          const totp = yield* Effect.flip(
            sessions.createSession(strict.id, signedInWith(["totp"])),
          );
          const unstamped = yield* Effect.flip(sessions.createSession(strict.id));
          const passkey = yield* sessions.createSession(strict.id, signedInWith(["passkey"]));
          return { password, totp, unstamped, passkey };
        }),
      );
      expect(outcome.password._tag).toBe("PhishingResistantRequiredError");
      expect(outcome.totp._tag).toBe("PhishingResistantRequiredError");
      expect(outcome.unstamped._tag).toBe("PhishingResistantRequiredError");
      expect(outcome.passkey.session.userId).toBe(strict.id);
    }),
  );

  it.effect("leave machine and impersonation sessions to their own checks", () =>
    Effect.gen(function* () {
      yield* run(
        [strict],
        Effect.gen(function* () {
          const sessions = yield* SessionService;
          yield* sessions.createSession(strict.id, { credentialClass: "machine" });
          yield* sessions.createSession(strict.id, { impersonatedBy: "admin-1" });
          expect(yield* sessions.listSessions(strict.id)).toHaveLength(2);
        }),
      );
    }),
  );

  it.effect("does nothing to an account without the mark", () =>
    Effect.gen(function* () {
      const plain = fixtureUser();
      yield* run(
        [plain],
        Effect.gen(function* () {
          const issued = yield* (yield* SessionService).createSession(
            plain.id,
            signedInWith(["password"]),
          );
          expect(issued.session.userId).toBe(plain.id);
        }),
      );
    }),
  );

  it.effect("refuses a password step-up before the password is checked", () =>
    Effect.gen(function* () {
      const reauth = ReauthenticationService.layer;
      const failure = yield* Effect.gen(function* () {
        const sessions = yield* SessionService;
        const { session } = yield* sessions.createSession(strict.id, signedInWith(["passkey"]));
        const service = yield* ReauthenticationService;
        return yield* Effect.flip(
          service.reauthenticate(session, { method: "password", password: "anything" }),
        );
      }).pipe(Effect.provide(reauth.pipe(Layer.provideMerge(stack([strict])))));
      expect(failure._tag).toBe("PhishingResistantRequiredError");
    }),
  );

  it.effect("is set by an administrator, which revokes the user's sessions", () =>
    Effect.gen(function* () {
      const admin = fixtureUser({ role: "admin" });
      const user = fixtureUser();
      yield* Effect.gen(function* () {
        const sessions = yield* SessionService;
        yield* sessions.createSession(user.id, signedInWith(["password"]));
        const service = yield* AdminService;
        const marked = yield* service.setPhishingResistantOnly(admin, user.id, true);
        expect(marked.attributes[PHISHING_RESISTANT_ONLY_ATTRIBUTE]).toBe(true);
        expect(yield* sessions.listSessions(user.id)).toEqual([]);
        const cleared = yield* service.setPhishingResistantOnly(admin, user.id, false);
        expect(cleared.attributes[PHISHING_RESISTANT_ONLY_ATTRIBUTE]).toBeUndefined();
      }).pipe(Effect.provide(stack([admin, user]).pipe(withAdmin({}))));
    }),
  );
});

describe("administrator revalidation", () => {
  const config = { privilegedRevalidationPeriod: 365 * DAY };

  it.effect("stamps a new administrator and refuses them once the date passes", () =>
    Effect.gen(function* () {
      const root = fixtureUser({ role: "admin" });
      const user = fixtureUser();
      yield* Effect.gen(function* () {
        const service = yield* AdminService;
        const promoted = yield* service.setRole(root, user.id, "admin");
        const deadline = promoted.attributes[ROLE_REVALIDATE_BY_ATTRIBUTE];
        expect(deadline).toBe(365 * DAY);
        yield* service.requireAdmin(promoted);

        yield* TestClock.adjust(365 * DAY);
        const lapsed = yield* Effect.flip(service.requireAdmin(promoted));
        expect(lapsed.code).toBe("ROLE_REVALIDATION_REQUIRED");

        const self = yield* Effect.flip(service.revalidateRole(promoted, promoted.id));
        expect(self._tag).toBe("AdminError");

        const renewed = yield* service.revalidateRole(root, user.id);
        expect(renewed.attributes[ROLE_REVALIDATE_BY_ATTRIBUTE]).toBe(2 * 365 * DAY);
        yield* service.requireAdmin(renewed);

        const demoted = yield* service.setRole(root, user.id, "user");
        expect(demoted.attributes[ROLE_REVALIDATE_BY_ATTRIBUTE]).toBeUndefined();
      }).pipe(Effect.provide(stack([root, user]).pipe(withAdmin(config))));
    }),
  );

  it.effect("refuses to revalidate a non-administrator or without a period", () =>
    Effect.gen(function* () {
      const root = fixtureUser({ role: "admin" });
      const other = fixtureUser({ role: "admin" });
      const user = fixtureUser();
      yield* Effect.gen(function* () {
        const service = yield* AdminService;
        expect((yield* Effect.flip(service.revalidateRole(root, user.id)))._tag).toBe("AdminError");
      }).pipe(Effect.provide(stack([root, user]).pipe(withAdmin(config))));
      yield* Effect.gen(function* () {
        const service = yield* AdminService;
        expect((yield* Effect.flip(service.revalidateRole(root, other.id)))._tag).toBe(
          "AdminError",
        );
      }).pipe(Effect.provide(stack([root, other]).pipe(withAdmin({}))));
    }),
  );

  it.effect("fails the layer on a period that is not finite and positive", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.provide(
          Effect.asVoid(AdminService),
          stack([]).pipe(withAdmin({ privilegedRevalidationPeriod: Number.NaN })),
        ),
      );
      expect(Exit.hasDies(exit)).toBe(true);
    }),
  );
});

describe("AccountHygieneService.sweep", () => {
  const idlePeriod = 45 * DAY;

  const sweeping = <A, E>(
    users: ReadonlyArray<Types.User>,
    config: Partial<Parameters<typeof AccountHygieneService.layer>[0]>,
    program: Effect.Effect<
      A,
      E,
      | AccountHygieneService
      | SessionService
      | SessionStore
      | AccountActivityStore
      | UserServiceStore
      | ApiKeyStore
    >,
  ) =>
    program.pipe(
      Effect.provide(
        AccountHygieneService.layer({ idlePeriod, ...config }).pipe(
          Layer.provideMerge(stack(users)),
        ),
      ),
    );

  it.effect("disables an account idle past the period and revokes what it holds", () =>
    Effect.gen(function* () {
      const idle = fixtureUser();
      const active = fixtureUser();
      yield* sweeping(
        [idle, active],
        {},
        Effect.gen(function* () {
          const sessions = yield* SessionService;
          yield* sessions.createSession(idle.id, signedInWith(["password"]));
          yield* (yield* ApiKeyStore).create({
            id: "key-1",
            start: "abcdef",
            userId: idle.id,
            keyHash: "digest",
            enabled: true,
            metadata: {},
            createdAt: DateTime.makeUnsafe(0),
            updatedAt: DateTime.makeUnsafe(0),
          });
          yield* TestClock.adjust(40 * DAY);
          yield* sessions.createSession(active.id, signedInWith(["password"]));
          yield* TestClock.adjust(10 * DAY);

          const result = yield* (yield* AccountHygieneService).sweep;
          expect(result).toEqual({ idle: [idle.id], disabled: true });

          const users = yield* UserServiceStore;
          const banned = yield* users.get(idle.id);
          expect(attributeOf(banned, "banned")).toEqual(Option.some(true));
          expect(attributeOf(banned, "banReason")).toEqual(Option.some(IDLE_BAN_REASON));
          expect(attributeOf(yield* users.get(active.id), "banned")).toEqual(
            Option.some(undefined),
          );
          expect(yield* (yield* SessionStore).listByUserId(idle.id)).toEqual([]);
          expect(yield* (yield* ApiKeyStore).listByUserId(idle.id)).toEqual([]);

          // A banned account is not counted again.
          expect((yield* (yield* AccountHygieneService).sweep).idle).toEqual([]);
        }),
      );
    }),
  );

  it.effect("reads an account that never signed in by its creation", () =>
    Effect.gen(function* () {
      const fresh = fixtureUser();
      yield* sweeping(
        [fresh],
        {},
        Effect.gen(function* () {
          const hygiene = yield* AccountHygieneService;
          yield* TestClock.adjust(DateTime.toEpochMillis(fixtureEpoch) + 44 * DAY);
          expect((yield* hygiene.sweep).idle).toEqual([]);
          yield* TestClock.adjust(2 * DAY);
          expect((yield* hygiene.sweep).idle).toEqual([fresh.id]);
        }),
      );
    }),
  );

  it.effect("pages through every account and skips the exempt", () =>
    Effect.gen(function* () {
      const users = ["a", "b", "c", "d", "e"].map((id) => fixtureUser({ id }));
      yield* sweeping(
        users,
        { batchSize: 2, action: "report", exempt: (user) => user.id === "c" },
        Effect.gen(function* () {
          yield* TestClock.adjust(DateTime.toEpochMillis(fixtureEpoch) + 46 * DAY);
          const result = yield* (yield* AccountHygieneService).sweep;
          expect(result).toEqual({ idle: ["a", "b", "d", "e"], disabled: false });
          // `report` changes nothing.
          const store = yield* UserServiceStore;
          expect(attributeOf(yield* store.get("a"), "banned")).toEqual(Option.some(undefined));
        }),
      );
    }),
  );

  it.effect("keeps the later sign-in when an earlier one is recorded late", () =>
    Effect.gen(function* () {
      const user = fixtureUser();
      yield* run(
        [user],
        Effect.gen(function* () {
          const activity = yield* AccountActivityStore;
          yield* activity.recordSignIn(user.id, at(2_000));
          yield* activity.recordSignIn(user.id, at(1_000));
          expect(
            Option.map(yield* activity.lastSignIn(user.id), (date) => DateTime.toEpochMillis(date)),
          ).toEqual(Option.some(2_000));
        }),
      );
    }),
  );

  it.effect("records interactive sign-ins only", () =>
    Effect.gen(function* () {
      const user = fixtureUser();
      yield* run(
        [user],
        Effect.gen(function* () {
          const sessions = yield* SessionService;
          const activity = yield* AccountActivityStore;
          yield* sessions.createSession(user.id, { credentialClass: "machine" });
          yield* sessions.createSession(user.id, { impersonatedBy: "admin-1" });
          expect(Option.isNone(yield* activity.lastSignIn(user.id))).toBe(true);
          yield* TestClock.adjust(5_000);
          yield* sessions.createSession(user.id, signedInWith(["password"]));
          expect(
            Option.map(yield* activity.lastSignIn(user.id), (date) => DateTime.toEpochMillis(date)),
          ).toEqual(Option.some(5_000));
        }),
      );
    }),
  );

  it.effect("sweeps on its schedule while the scheduled layer lives", () =>
    Effect.gen(function* () {
      const idle = fixtureUser();
      const banned = yield* Effect.gen(function* () {
        yield* TestClock.adjust(DateTime.toEpochMillis(fixtureEpoch) + 46 * DAY);
        return yield* Effect.scoped(
          Effect.gen(function* () {
            yield* Layer.build(
              AccountHygieneService.layerScheduled({ idlePeriod }, Schedule.spaced("1 hour")),
            );
            yield* Effect.yieldNow;
            return attributeOf(yield* (yield* UserServiceStore).get(idle.id), "banned");
          }),
        );
      }).pipe(Effect.provide(stack([idle])));
      expect(banned).toEqual(Option.some(true));
    }),
  );

  it.effect("fails the layer on a period that is not finite and positive", () =>
    Effect.gen(function* () {
      const exit = yield* Effect.exit(
        Effect.provide(
          Effect.asVoid(AccountHygieneService),
          AccountHygieneService.layer({ idlePeriod: 0 }).pipe(Layer.provide(stack([]))),
        ),
      );
      expect(Exit.hasDies(exit)).toBe(true);
    }),
  );
});
