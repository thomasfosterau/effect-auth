/**
 * The contracts of the stores beyond sign-in, as one suite each dialect runs on
 * a real engine: the core's conformance suites where they exist, and cases from
 * the documented contracts otherwise, ending in real flows through
 * `EmailPasswordService` and `UserService`. Never published.
 */

import { createHash } from "node:crypto";
import * as Context from "effect/Context";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import { TestClock } from "effect/testing";
import { describe, expect, it } from "vite-plus/test";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Testing from "@thomasfosterau/effect-auth/testing";
import * as AccountActivityStore from "../AccountActivityStore.ts";
import * as ApiKeyStore from "../ApiKeyStore.ts";
import type {
  ApiKeySchema,
  DeviceAuthorizationSchema,
  RateLimitSchema,
  TokenSchema,
} from "../Columns.ts";
import { DrizzleDatabase } from "../Database.ts";
import { resolveSchema, writeValues } from "../Columns.ts";
import * as AuditStore from "../AuditStore.ts";
import * as DeviceAuthorizationStore from "../DeviceAuthorizationStore.ts";
import * as EmailPasswordStore from "../EmailPasswordStore.ts";
import * as IdentifierStore from "../IdentifierStore.ts";
import * as OrganizationStore from "../OrganizationStore.ts";
import * as RateLimitStore from "../RateLimitStore.ts";
import type { Tables } from "../Schema.ts";
import * as SessionStore from "../SessionStore.ts";
import * as TokenStore from "../TokenStore.ts";
import * as UserServiceStore from "../UserServiceStore.ts";
import * as UserStore from "../UserStore.ts";
import { presentKeys, queryRunner } from "../internal.ts";
import { conformance } from "@thomasfosterau/effect-auth-adapter-testing/Conformance";

/** The store key a service computes for `token`: its SHA-256 hex digest. */
const hashToken = (token: string): string => createHash("sha256").update(token).digest("hex");

/**
 * `RateLimitStore.purgeExpired` over the same database and tables as the
 * stores, so a case can run it without knowing the dialect.
 */
class PurgeRateLimits extends Context.Service<
  PurgeRateLimits,
  (options?: RateLimitStore.PurgeExpiredOptions) => Effect.Effect<void, Auth.Errors.AuthError>
>()("@thomasfosterau/effect-auth-drizzle/testing/AuthStoresContract/PurgeRateLimits") {}

/** Write a user row as the application's own user writer would. */
class SeedUser extends Context.Service<
  SeedUser,
  (user: Auth.Types.User) => Effect.Effect<void, Auth.Errors.AuthError>
>()("@thomasfosterau/effect-auth-drizzle/testing/AuthStoresContract/SeedUser") {}

/** Every store the suite exercises. */
export type AuthStores =
  | PurgeRateLimits
  | SeedUser
  | Auth.AccountActivityStore.AccountActivityStore
  | Auth.ApiKey.ApiKeyStore
  | Auth.AuditLog.AuditStore
  | Auth.DeviceAuthorization.DeviceAuthorizationStore
  | Auth.Email.EmailPasswordStore
  | Auth.Password.PasswordResetUserStore
  | Auth.RateLimit.RateLimitStore
  | Auth.Email.EmailVerificationStore
  | Auth.Password.PasswordResetStore
  | Auth.SessionStore.SessionStore
  | Auth.UserStore.UserStore
  | Auth.User.UserServiceStore
  | Auth.Identifier.IdentifierStore
  | Auth.Organization.OrganizationStores
  | Auth.Organization.OrganizationDomainStore;

/** Application tables standing in for the dialect's API key, token and rate-limit tables. */
export interface MappedTables {
  readonly apiKeys?: ApiKeySchema;
  readonly tokens?: TokenSchema;
  readonly rateLimits?: RateLimitSchema;
  readonly deviceAuthorizations?: DeviceAuthorizationSchema;
}

/**
 * The stores over one dialect's tables, still needing the database; `mapped`
 * swaps in an application's own tables for the stores that take one.
 */
export const authStoresLayer = (
  tables: Tables,
  mapped: MappedTables = {},
): Layer.Layer<AuthStores, never, DrizzleDatabase> =>
  Layer.mergeAll(
    AccountActivityStore.layer(tables),
    ApiKeyStore.layer(mapped.apiKeys ?? tables),
    AuditStore.layer(tables),
    EmailPasswordStore.layer(tables),
    EmailPasswordStore.passwordResetUserLayer(tables),
    RateLimitStore.layer(mapped.rateLimits ?? tables),
    TokenStore.layer(mapped.tokens ?? tables),
    DeviceAuthorizationStore.layer(mapped.deviceAuthorizations ?? tables),
    SessionStore.layer(tables),
    UserStore.layer(tables),
    UserServiceStore.layer(tables),
    IdentifierStore.layer(tables),
    OrganizationStore.layer(tables),
    OrganizationStore.domainLayer(tables),
    Layer.effect(
      SeedUser,
      Effect.map(Effect.service(DrizzleDatabase), (handle) => {
        const query = queryRunner(handle);
        const users = resolveSchema(tables).users;
        return (user: Auth.Types.User) =>
          query("seedUser", (db) =>
            db
              .insert(users.table)
              .values(
                writeValues(users, {
                  id: user.id,
                  name: user.name ?? null,
                  image: user.image ?? null,
                  attributes: user.attributes,
                  createdAt: DateTime.toDateUtc(user.createdAt),
                  updatedAt: DateTime.toDateUtc(user.updatedAt),
                }),
              )
              .execute(),
          ).pipe(Effect.asVoid);
      }),
    ),
    Layer.effect(
      PurgeRateLimits,
      Effect.map(
        Effect.context<DrizzleDatabase>(),
        (context) => (options?: RateLimitStore.PurgeExpiredOptions) =>
          RateLimitStore.purgeExpired(mapped.rateLimits ?? tables, options).pipe(
            Effect.provide(context),
          ),
      ),
    ),
  );

/** Runs a case against the file's database, with {@link authStoresLayer} provided. */
export type Run = <A, E>(effect: Effect.Effect<A, E, AuthStores>) => Promise<A>;

const millis = (offset: number): number =>
  DateTime.toEpochMillis(
    DateTime.add(DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"), { milliseconds: offset }),
  );

const dateAt = (offset: number): DateTime.Utc => DateTime.makeUnsafe(millis(offset));

const utcAt = (offset: number): DateTime.Utc => DateTime.makeUnsafe(millis(offset));

const uuid = (): string => globalThis.crypto.randomUUID();

const tokenRecord = (userId: string) => ({
  token: hashToken(uuid()),
  userId,
  email: `${userId}@example.com`,
  createdAt: utcAt(0),
  expiresAt: utcAt(60_000),
});

const emailPasswordCases = (label: string, run: Run): void => {
  describe(`${label}: EmailPasswordStore`, () => {
    it("creates a new user that UserStore reads back, with no password yet", async () => {
      const result = await run(
        Effect.gen(function* () {
          const store = yield* Auth.Email.EmailPasswordStore;
          const users = yield* Auth.UserStore.UserStore;
          const created = yield* store.createUser({ name: "Ada", attributes: { team: "core" } });

          return {
            created,
            read: yield* users.get(created.user.id),
            hash: yield* store.getPasswordHash(created.user.id),
          };
        }),
      );
      expect(result.created.created).toBe(true);
      expect(result.created.user.name).toBe("Ada");
      expect(result.created.user.attributes).toEqual({ team: "core" });
      expect(result.read).toEqual(Option.some(result.created.user));
      expect(Option.isNone(result.hash)).toBe(true);
    });

    it("sets, reads and clears the password hash; a missing user reads null", async () => {
      const result = await run(
        Effect.gen(function* () {
          const store = yield* Auth.Email.EmailPasswordStore;
          const resets = yield* Auth.Password.PasswordResetUserStore;
          const { user } = yield* store.createUser({});
          yield* store.setPasswordHash(user.id, "hash-1");
          const first = yield* store.getPasswordHash(user.id);
          yield* resets.setPasswordHash(user.id, "hash-2");
          const second = yield* store.getPasswordHash(user.id);
          yield* store.clearPasswordHash(user.id);
          // Writes to a missing user are no-ops.
          yield* store.setPasswordHash(uuid(), "hash-3");

          return {
            first,
            second,
            cleared: yield* store.getPasswordHash(user.id),
            missing: yield* store.getPasswordHash(uuid()),
          };
        }),
      );
      expect(result).toEqual({
        first: Option.some("hash-1"),
        second: Option.some("hash-2"),
        cleared: Option.none(),
        missing: Option.none(),
      });
    });

    it("signs up and signs in through EmailPasswordService", async () => {
      const service = Auth.Email.EmailPasswordService.layer().pipe(
        Layer.provideMerge(
          Auth.SessionService.SessionService.layer({
            sessionExpiresIn: { activePeriod: 86_400_000, idlePeriod: 3_600_000 },
          }),
        ),
        Layer.provideMerge(Auth.Password.PasswordHasher.layer()),
        Layer.provideMerge(Auth.Hooks.Hooks.Default),
      );
      const result = await run(
        Effect.gen(function* () {
          const auth = yield* Auth.Email.EmailPasswordService;
          const sessions = yield* Auth.SessionService.SessionService;
          const email = `${uuid()}@example.com`;
          const signedUp = yield* auth.signUp({ email, password: "correct horse battery" });
          const signedIn = yield* auth.signIn({ email, password: "correct horse battery" });
          const wrong = yield* Effect.flip(auth.signIn({ email, password: "wrong horse battery" }));
          // The raw token is the credential; the session (and its row) holds its digest.
          const token = signedIn.token ?? "";
          const validated = yield* sessions.validateSession(token);
          const stored = yield* Auth.SessionStore.SessionStore.use((store) =>
            store.get(signedIn.session?.id ?? ""),
          );

          return {
            signedUp: signedUp.user.id,
            validated: validated.user.id,
            digest: hashToken(token),
            sessionId: signedIn.session?.id,
            storedId: Option.getOrUndefined(stored)?.id,
            wrong: wrong._tag,
          };
        }).pipe(Effect.provide(service)),
      );
      expect(result.validated).toBe(result.signedUp);
      expect(result.sessionId).toBe(result.digest);
      expect(result.storedId).toBe(result.digest);
      expect(result.wrong).toBe("InvalidCredentialsError");
    });
  });
};

const userServiceCases = (label: string, run: Run): void => {
  describe(`${label}: UserServiceStore`, () => {
    it("get reads the user UserStore reads, and null on a miss", async () => {
      const result = await run(
        Effect.gen(function* () {
          const { user } = yield* Auth.Email.EmailPasswordStore.use((store) =>
            store.createUser({ name: "Ada", attributes: { team: "core" } }),
          );
          const store = yield* Auth.User.UserServiceStore;

          return {
            user,
            read: yield* store.get(user.id),
            viaUserStore: yield* Auth.UserStore.UserStore.use((users) => users.get(user.id)),
            missing: yield* store.get(uuid()),
          };
        }),
      );
      expect(result.read).toEqual(Option.some(result.user));
      expect(result.read).toEqual(result.viaUserStore);
      expect(Option.isNone(result.missing)).toBe(true);
    });

    it("update writes name, image, updatedAt and the attributes, and returns the user", async () => {
      const updatedAt = dateAt(90_000);
      const result = await run(
        Effect.gen(function* () {
          const { user } = yield* Auth.Email.EmailPasswordStore.use((store) =>
            store.createUser({ name: "Ada", image: "a.png", attributes: { team: "core" } }),
          );
          const store = yield* Auth.User.UserServiceStore;
          const renamed = yield* store.update({
            ...user,
            name: "Grace",
            image: "g.png",
            updatedAt,
            attributes: { plan: "pro", nested: { seats: 3 } },
          });
          const first = yield* store.get(user.id);
          // Absent fields are cleared, not kept.
          const { name: _name, image: _image, ...bare } = renamed;
          yield* store.update({ ...bare, attributes: {} });

          return { renamed, first, cleared: yield* store.get(user.id) };
        }),
      );
      expect(result.first).toEqual(Option.some(result.renamed));
      expect(Option.getOrUndefined(result.first)?.name).toBe("Grace");
      expect(Option.getOrUndefined(result.first)?.image).toBe("g.png");
      expect(Option.getOrUndefined(result.first)?.updatedAt).toEqual(updatedAt);
      expect(Option.getOrUndefined(result.first)?.attributes).toEqual({
        plan: "pro",
        nested: { seats: 3 },
      });
      expect(Option.getOrUndefined(result.cleared)?.name).toBeUndefined();
      expect(Option.getOrUndefined(result.cleared)?.image).toBeUndefined();
      expect(Option.getOrUndefined(result.cleared)?.attributes).toEqual({});
    });

    it("update of a missing user writes nothing and returns the user given", async () => {
      const ghost: Auth.Types.User = {
        id: uuid(),
        name: "Nobody",
        createdAt: dateAt(0),
        updatedAt: dateAt(0),
        attributes: {},
      };
      const result = await run(
        Effect.gen(function* () {
          const store = yield* Auth.User.UserServiceStore;

          return { returned: yield* store.update(ghost), read: yield* store.get(ghost.id) };
        }),
      );
      expect(result).toEqual({ returned: ghost, read: Option.none() });
    });

    it("delete removes the user; a delete of a missing user is a no-op", async () => {
      const result = await run(
        Effect.gen(function* () {
          const { user } = yield* Auth.Email.EmailPasswordStore.use((store) =>
            store.createUser({}),
          );
          const { user: other } = yield* Auth.Email.EmailPasswordStore.use((store) =>
            store.createUser({}),
          );
          const store = yield* Auth.User.UserServiceStore;
          yield* store.delete(user.id);
          yield* store.delete(uuid());

          return { deleted: yield* store.get(user.id), other: yield* store.get(other.id) };
        }),
      );
      expect(Option.isNone(result.deleted)).toBe(true);
      expect(Option.isNone(result.other)).toBe(false);
    });

    it("UserService round-trips over the store", async () => {
      // `deleteUser` deletes the account through `AccountDeletion`.
      const accountDeletion = Auth.AccountManagement.accountDeletionLayer.pipe(
        Layer.provide(
          Auth.SessionService.SessionService.layer({
            sessionExpiresIn: { activePeriod: 86_400_000, idlePeriod: 3_600_000 },
          }),
        ),
        Layer.provide(Auth.Hooks.Hooks.Default),
      );
      const result = await run(
        Effect.gen(function* () {
          const { user } = yield* Auth.Email.EmailPasswordStore.use((store) =>
            store.createUser({ name: "Ada" }),
          );
          const service = yield* Auth.User.UserService;
          const renamed = yield* service.updateUser(user.id, { name: "Grace" });
          const tagged = yield* service.updateUserAttributes(user.id, { theme: "dark" });
          const read = yield* service.getUser(user.id);
          yield* service.deleteUser(user.id);
          const gone = yield* Effect.flip(service.getUser(user.id));

          return { renamed, tagged, read, gone: gone._tag };
        }).pipe(Effect.provide(Auth.User.UserService.layer().pipe(Layer.provide(accountDeletion)))),
      );
      expect(result.renamed.name).toBe("Grace");
      expect(result.read).toEqual(result.tagged);
      expect(result.read.name).toBe("Grace");
      expect(result.read.attributes).toEqual({ theme: "dark" });
      expect(result.gone).toBe("UserNotFoundError");
    });
  });
};

const rateLimitCases = (label: string, run: Run): void => {
  describe(`${label}: RateLimitStore`, () => {
    it("counts from 1 in a new window, and get reads the entry", async () => {
      const key = `ip:${uuid()}`;
      const result = await run(
        Effect.gen(function* () {
          const store = yield* Auth.RateLimit.RateLimitStore;
          const missing = yield* store.get(key);
          const counts = [
            yield* store.increment(key, 60),
            yield* store.increment(key, 60),
            yield* store.increment(key, 60),
          ];

          return { missing, counts, entry: yield* store.get(key) };
        }),
      );
      expect(Option.isNone(result.missing)).toBe(true);
      expect(result.counts).toEqual([1, 2, 3]);
      expect(Option.getOrUndefined(result.entry)?.count).toBe(3);
      expect(Option.getOrUndefined(result.entry)?.resetAt).toBeGreaterThan(millis(0));
      expect(Option.exists(result.entry, (found) => "blockedUntil" in found)).toBe(false);
    });

    it("gives concurrent increments distinct counts", async () => {
      const key = `ip:${uuid()}`;
      const counts = await run(
        Effect.gen(function* () {
          const store = yield* Auth.RateLimit.RateLimitStore;
          return yield* Effect.all(
            Array.makeBy(8, () => store.increment(key, 60)),
            { concurrency: "unbounded" },
          );
        }),
      );
      expect(
        Array.sort(counts, (left: number, right: number) =>
          left < right ? -1 : left > right ? 1 : 0,
        ),
      ).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    });

    it("re-opens an expired window at 1 and drops its block; set round-trips", async () => {
      const expired = `ip:${uuid()}`;
      const open = `ip:${uuid()}`;
      const result = await run(
        Effect.gen(function* () {
          const store = yield* Auth.RateLimit.RateLimitStore;
          yield* store.set(
            expired,
            { key: expired, count: 9, resetAt: millis(0), blockedUntil: millis(1) },
            60,
          );
          const blocked = {
            key: open,
            count: 4,
            resetAt: millis(10 ** 12),
            blockedUntil: millis(10 ** 12),
          };
          yield* store.set(open, { key: open, count: 2, resetAt: millis(10 ** 12) }, 60);
          yield* store.set(open, blocked, 60);

          return {
            reopened: yield* store.increment(expired, 60),
            after: yield* store.get(expired),
            open: yield* store.get(open),
            blocked,
          };
        }),
      );
      expect(result.reopened).toBe(1);
      expect(Option.getOrUndefined(result.after)?.count).toBe(1);
      expect(Option.exists(result.after, (found) => "blockedUntil" in found)).toBe(false);
      expect(result.open).toEqual(Option.some(result.blocked));
    });

    it("delete removes the entry and is a no-op for an unknown key", async () => {
      const key = `ip:${uuid()}`;
      const result = await run(
        Effect.gen(function* () {
          const store = yield* Auth.RateLimit.RateLimitStore;
          yield* store.increment(key, 60);
          yield* store.delete(key);
          yield* store.delete(uuid());

          return { gone: yield* store.get(key), restarted: yield* store.increment(key, 60) };
        }),
      );
      expect(result).toEqual({ gone: Option.none(), restarted: 1 });
    });

    it("purgeExpired deletes rows whose window and block have both passed, keeps open or blocked ones, and is idempotent", async () => {
      // A fixed instant before the real clock: the other cases' rows all reset
      // after it, so the purge leaves them alone.
      const now = millis(0);
      const entries: ReadonlyArray<Auth.RateLimit.RateLimitEntry> = [
        // Window and block both passed, or the block never set: purged.
        { key: `ip:${uuid()}`, count: 3, resetAt: now - 60_000 },
        { key: `ip:${uuid()}`, count: 9, resetAt: now - 60_000, blockedUntil: now - 60_000 },
        // Both end exactly now, which the limiter already treats as over: purged.
        { key: `ip:${uuid()}`, count: 1, resetAt: now, blockedUntil: now },
        // Inside its window, and past its window but still blocked: kept.
        { key: `ip:${uuid()}`, count: 2, resetAt: now + 60_000 },
        { key: `ip:${uuid()}`, count: 9, resetAt: now - 60_000, blockedUntil: now + 60_000 },
      ];
      const result = await run(
        Effect.gen(function* () {
          yield* TestClock.setTime(now);
          const store = yield* Auth.RateLimit.RateLimitStore;
          yield* Effect.forEach(entries, (entry) => store.set(entry.key, entry, 60), {
            concurrency: 1,
            discard: true,
          });
          const read = Effect.forEach(entries, (entry) => store.get(entry.key), {
            concurrency: 1,
          });
          const purge = yield* PurgeRateLimits;
          yield* purge();
          const first = yield* read;
          yield* purge();

          return { first, second: yield* read };
        }).pipe(Effect.provide(TestClock.layer())),
      );
      expect(result.first).toEqual([
        Option.none(),
        Option.none(),
        Option.none(),
        Option.fromUndefinedOr(entries[3]),
        Option.fromUndefinedOr(entries[4]),
      ]);
      expect(result.second).toEqual(result.first);
    });

    it("purgeExpired with a limit deletes at most that many rows per call, and repeated calls drain every spent row", async () => {
      // The same fixed instant as the case above, so only this case's spent
      // rows are spent at it.
      const now = millis(0);
      const spent = globalThis.Array.from(
        { length: 5 },
        (_, index): Auth.RateLimit.RateLimitEntry => ({
          key: `ip:${uuid()}`,
          count: 1,
          resetAt: now - 60_000,
          ...presentKeys({ blockedUntil: index % 2 === 0 ? undefined : now - 1 }),
        }),
      );
      const kept: ReadonlyArray<Auth.RateLimit.RateLimitEntry> = [
        { key: `ip:${uuid()}`, count: 2, resetAt: now + 60_000 },
        { key: `ip:${uuid()}`, count: 9, resetAt: now - 60_000, blockedUntil: now + 60_000 },
      ];
      const all = [...spent, ...kept];
      const result = await run(
        Effect.gen(function* () {
          yield* TestClock.setTime(now);
          const store = yield* Auth.RateLimit.RateLimitStore;
          const purge = yield* PurgeRateLimits;
          yield* Effect.forEach(all, (entry) => store.set(entry.key, entry, 60), {
            concurrency: 1,
            discard: true,
          });
          const spentLeft = Effect.map(
            Effect.forEach(spent, (entry) => store.get(entry.key), { concurrency: 1 }),
            (rows) => rows.filter((row) => Option.isSome(row)).length,
          );
          const ticks = yield* Effect.forEach(
            [1, 2, 3, 4],
            () => Effect.andThen(purge({ limit: 2 }), spentLeft),
            { concurrency: 1 },
          );
          const left = yield* Effect.forEach(all, (entry) => store.get(entry.key), {
            concurrency: 1,
          });

          return { ticks, left };
        }).pipe(Effect.provide(TestClock.layer())),
      );
      expect(result.ticks).toEqual([3, 1, 0, 0]);
      expect(result.left).toEqual([...spent.map(() => Option.none()), ...kept.map(Option.some)]);
    });
  });
};

const organizationCases = (label: string, run: Run): void => {
  describe(`${label}: OrganizationStore and OrganizationDomainStore`, () => {
    it("upsertOrgRole replaces a role's permissions and keeps its stored id", async () => {
      const organizationId = uuid();
      const first: Auth.Organization.OrgRole = {
        id: uuid(),
        organizationId,
        role: "editor",
        permissions: ["post:read"],
        createdAt: utcAt(0),
        updatedAt: utcAt(0),
      };
      const result = await run(
        Effect.gen(function* () {
          const orgRoles = yield* Auth.Organization.OrgRoleStore;
          yield* orgRoles.upsertOrgRole(first);
          const replaced = yield* orgRoles.upsertOrgRole({
            ...first,
            id: uuid(),
            permissions: ["post:read", "post:write"],
            createdAt: utcAt(5_000),
            updatedAt: utcAt(5_000),
          });

          return { replaced, roles: yield* orgRoles.listOrgRoles(organizationId) };
        }),
      );
      const expected = {
        ...first,
        permissions: ["post:read", "post:write"],
        updatedAt: utcAt(5_000),
      };
      expect(result).toEqual({ replaced: expected, roles: [expected] });
    });

    it("refuses a second membership of one user in one organization", async () => {
      const member: Auth.Organization.Member = {
        id: uuid(),
        organizationId: uuid(),
        userId: uuid(),
        role: "member",
        createdAt: utcAt(0),
      };
      const exit = await run(
        Effect.gen(function* () {
          const members = yield* Auth.Organization.MemberStore;
          yield* members.createMember(member);
          return yield* Effect.exit(members.createMember({ ...member, id: uuid() }));
        }),
      );
      expect(exit._tag).toBe("Failure");
    });

    it("holds one verified claim per domain, beside any number of pending ones", async () => {
      const domain = `${uuid()}.test`;
      const claim = (
        verificationState: Auth.Organization.DomainVerificationState,
      ): Auth.Organization.OrganizationDomain => ({
        id: uuid(),
        organizationId: uuid(),
        domain,
        verificationState,
        verificationStrategy: "manual",
        createdAt: utcAt(0),
      });
      const result = await run(
        Effect.gen(function* () {
          const store = yield* Auth.Organization.OrganizationDomainStore;
          yield* store.create(claim("pending"));
          yield* store.create(claim("pending"));
          const verified = yield* store.create(claim("verified"));
          const second = yield* Effect.exit(store.create(claim("verified")));

          return {
            second: second._tag,
            found: yield* store.getVerifiedByDomain(domain),
            claims: (yield* store.listByDomain(domain)).length,
            verified,
          };
        }),
      );
      expect(result).toEqual({
        second: "Failure",
        found: Option.some(result.verified),
        claims: 3,
        verified: result.verified,
      });
    });
  });
};

const tokenCases = (label: string, run: Run): void => {
  describe(`${label}: EmailVerificationStore and PasswordResetStore`, () => {
    it("round-trip a record by its digest, and a miss is None", async () => {
      const verification = tokenRecord(uuid());
      const reset = tokenRecord(uuid());
      const result = await run(
        Effect.gen(function* () {
          const verifications = yield* Auth.Email.EmailVerificationStore;
          const resets = yield* Auth.Password.PasswordResetStore;

          return {
            created: yield* verifications.create(verification),
            verification: yield* verifications.get(verification.token),
            reset: yield* Effect.andThen(resets.create(reset), resets.get(reset.token)),
            missing: yield* verifications.get(hashToken(uuid())),
          };
        }),
      );
      expect(result.created).toEqual(verification);
      expect(result.verification).toEqual(Option.some(verification));
      expect(result.reset).toEqual(Option.some(reset));
      expect(Option.isNone(result.missing)).toBe(true);
    });

    it("keep the two purposes apart in one table", async () => {
      const userId = uuid();
      const verification = tokenRecord(userId);
      const reset = tokenRecord(userId);
      const result = await run(
        Effect.gen(function* () {
          const verifications = yield* Auth.Email.EmailVerificationStore;
          const resets = yield* Auth.Password.PasswordResetStore;
          yield* verifications.create(verification);
          yield* resets.create(reset);
          const crossed = {
            verificationAsReset: yield* resets.get(verification.token),
            resetAsVerification: yield* verifications.get(reset.token),
          };
          // A reset request clears the user's pending resets, never their verification.
          yield* resets.delete(verification.token);
          yield* resets.deleteByUserId(userId);

          return {
            ...crossed,
            verification: yield* verifications.get(verification.token),
            reset: yield* resets.get(reset.token),
          };
        }),
      );
      expect(result).toEqual({
        verificationAsReset: Option.none(),
        resetAsVerification: Option.none(),
        verification: Option.some(verification),
        reset: Option.none(),
      });
    });

    it("delete and deleteByUserId remove only their rows, and are no-ops on a miss", async () => {
      const userId = uuid();
      const first = tokenRecord(userId);
      const second = tokenRecord(userId);
      const other = tokenRecord(uuid());
      const result = await run(
        Effect.gen(function* () {
          const store = yield* Auth.Email.EmailVerificationStore;
          yield* Effect.forEach([first, second, other], store.create, {
            concurrency: 1,
            discard: true,
          });
          yield* store.delete(first.token);
          yield* store.delete(hashToken(uuid()));
          const afterDelete = yield* store.get(second.token);
          yield* store.deleteByUserId(userId);
          yield* store.deleteByUserId(uuid());

          return {
            afterDelete,
            first: yield* store.get(first.token),
            second: yield* store.get(second.token),
            other: yield* store.get(other.token),
          };
        }),
      );
      expect(result).toEqual({
        afterDelete: Option.some(second),
        first: Option.none(),
        second: Option.none(),
        other: Option.some(other),
      });
    });

    it("getLatestByUserId reads the user's newest record of its own purpose, and None when there is none", async () => {
      const userId = uuid();
      const older = tokenRecord(userId);
      const newer = { ...tokenRecord(userId), createdAt: utcAt(2_000) };
      const middle = { ...tokenRecord(userId), createdAt: utcAt(1_000) };
      // A newer reset for the same user is the other purpose's.
      const reset = { ...tokenRecord(userId), createdAt: utcAt(5_000) };
      const result = await run(
        Effect.gen(function* () {
          const store = yield* Auth.Email.EmailVerificationStore;
          const resets = yield* Auth.Password.PasswordResetStore;
          yield* Effect.forEach([older, newer, middle], store.create, {
            concurrency: 1,
            discard: true,
          });
          yield* resets.create(reset);

          return {
            latest: yield* store.getLatestByUserId(userId),
            none: yield* store.getLatestByUserId(uuid()),
          };
        }),
      );
      expect(result).toEqual({ latest: Option.some(newer), none: Option.none() });
    });
  });
};

/** Write `user` through the suite's {@link SeedUser}. */
const seedUser = (user: Auth.Types.User) => SeedUser.use((seed) => seed(user));

/** Register every case, `label` naming the engine and driver. */
export const authStoresContract = (label: string, run: Run): void => {
  conformance(`${label}: ApiKeyStore`, Testing.apiKeyStoreConformance(), run);
  conformance(`${label}: UserServiceStore`, Testing.userServiceStoreConformance({ seedUser }), run);
  // With the users seeded, so `createWithinLimit` locks the user's row.
  conformance(`${label}: SessionStore`, Testing.sessionStoreConformance({ seedUser }), run);
  conformance(
    `${label}: AccountActivityStore`,
    Testing.accountActivityStoreConformance({ seedUser }),
    run,
  );
  conformance(`${label}: RateLimitStore`, Testing.tokenBucketStoreConformance(), run);
  // The per-user deletes core's account deletion calls.
  conformance(`${label}: EmailVerificationStore`, Testing.emailVerificationStoreConformance(), run);
  conformance(`${label}: PasswordResetStore`, Testing.passwordResetStoreConformance(), run);
  conformance(
    `${label}: DeviceAuthorizationStore`,
    Testing.deviceAuthorizationStoreConformance(),
    run,
  );
  conformance(`${label}: OrganizationStore`, Testing.organizationStoreConformance(), run);
  conformance(`${label}: AuditStore`, Testing.auditStoreConformance(), run);
  conformance(
    `${label}: OrganizationDomainStore`,
    Testing.organizationDomainStoreConformance(),
    run,
  );
  emailPasswordCases(label, run);
  userServiceCases(label, run);
  rateLimitCases(label, run);
  tokenCases(label, run);
  organizationCases(label, run);
};
