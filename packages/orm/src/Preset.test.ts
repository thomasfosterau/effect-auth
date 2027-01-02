import { it } from "@effect/vitest";
import { PgliteClient } from "@effect/sql-pglite";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as SqlClient from "effect/sql/SqlClient";
import * as TestClock from "effect/testing/TestClock";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Sql from "@thomasfosterau/effect-auth/sql";
import * as PgMigrator from "@thomasfosterau/effect-orm-pg/Migrator";
import * as Catalog from "@thomasfosterau/effect-orm-pg/Catalog";
import * as SqliteOrm from "@thomasfosterau/effect-orm-sqlite";
import * as SqliteClient from "@thomasfosterau/effect-orm-sqlite/Client";
import { describe, expect } from "vite-plus/test";
import * as AdminUserStore from "./AdminUserStore.ts";
import { OrmDatabase } from "./Database.ts";
import * as EmailPasswordStore from "./EmailPasswordStore.ts";
import * as FromSql from "./FromSql.ts";
import * as IdentifierStore from "./IdentifierStore.ts";
import { queryRunner } from "./internal.ts";
import * as Portable from "./Portable.ts";
import * as Preset from "./Preset.ts";
import { engines } from "./testing/Engines.ts";

const at = (millis: number) => DateTime.makeUnsafe(millis);

const makeUser = (email: string) =>
  Effect.gen(function* () {
    const store = yield* Auth.Email.EmailPasswordStore;
    const identifiers = yield* Auth.Identifier.IdentifierStore;
    const { user } = yield* store.createUser({ name: "Test User", attributes: { plan: "pro" } });
    yield* identifiers.create(
      Auth.Identifier.makeIdentifier({ userId: user.id, type: "email", value: email, now: at(1) }),
    );

    return user;
  });

// Each case opens its own database: a fresh PGlite takes several seconds when
// every package's suite runs at once, past vitest's 5 s default.
const freshDatabase = { timeout: 30_000 };

const ids = (result: { readonly users: ReadonlyArray<{ readonly id: string }> }) =>
  result.users.map((user) => user.id);

// Integration level: the store over each engine's database, fresh per case.
engines.forEach(({ label, tables, database }) => {
  const stores = Layer.mergeAll(
    AdminUserStore.layer(tables),
    EmailPasswordStore.layer(tables),
    IdentifierStore.layer(tables),
  ).pipe(Layer.provideMerge(database));

  describe(`AdminUserStore (${label})`, freshDatabase, () => {
    it.effect("lists, pages and searches users by their earliest email, and sets a password", () =>
      Effect.gen(function* () {
        const store = yield* Auth.Admin.AdminUserStore;
        const alice = yield* makeUser("alice@example.com");
        const bob = yield* makeUser("bob@example.com");
        const { user: created } = yield* store.createUser({
          name: "Carol",
          attributes: { role: "admin" },
        });
        expect(created.name).toBe("Carol");
        expect(created.attributes).toEqual({ role: "admin" });

        // A user with no email identifier sorts first.
        const all = yield* store.listUsers({});
        expect(all.total).toBe(3);
        expect(ids(all)).toEqual([created.id, alice.id, bob.id]);
        const page = yield* store.listUsers({ limit: 2, offset: 1 });
        expect(ids(page)).toEqual([alice.id, bob.id]);
        expect(page.total).toBe(3);
        expect((yield* store.listUsers({ searchEmail: "example.com" })).total).toBe(2);
        const narrow = yield* store.listUsers({ searchEmail: "alice" });
        expect(ids(narrow)).toEqual([alice.id]);
        expect(narrow.total).toBe(1);

        yield* store.setPasswordHash(created.id, "admin-hash");
        const passwords = yield* Auth.Email.EmailPasswordStore;
        expect(yield* passwords.getPasswordHash(created.id)).toEqual(Option.some("admin-hash"));
      }).pipe(Effect.provide(stores)),
    );

    it.effect("matches LIKE wildcards literally, ignores case and pages past an offset", () =>
      Effect.gen(function* () {
        const store = yield* Auth.Admin.AdminUserStore;
        const underscore = yield* makeUser("a_b@example.com");
        const plain = yield* makeUser("axb@example.com");
        const percent = yield* makeUser("c%d@example.com");
        expect(ids(yield* store.listUsers({ searchEmail: "a_b" }))).toEqual([underscore.id]);
        expect(ids(yield* store.listUsers({ searchEmail: "%" }))).toEqual([percent.id]);
        expect(ids(yield* store.listUsers({ searchEmail: "AXB@" }))).toEqual([plain.id]);
        const skipped = yield* store.listUsers({ offset: 2 });
        expect(ids(skipped)).toEqual([percent.id]);
        expect(skipped.total).toBe(3);
        expect(yield* store.listUsers({ limit: 0 })).toEqual({ users: [], total: 3 });
      }).pipe(Effect.provide(stores)),
    );
  });
});

const now = 1_000_000_000_000;
const past = at(now - 1);
const future = at(now + 60_000);
const expiry = (index: number) => (index === 0 ? past : future);

/** One expired and one live row in every table the sweep covers. */
const seed = Effect.fn("seed")(function* () {
  const query = queryRunner(yield* OrmDatabase);
  const tables = Portable.tables;
  yield* query("seed", (db) =>
    Effect.all(
      [
        db.insert(tables.sessions).values(
          ["s-old", "s-new"].map((id, index) => ({
            id,
            userId: "u",
            createdAt: at(1),
            lastActivityAt: at(1),
            expiresAt: expiry(index),
          })),
        ),
        db.insert(tables.oauthStates).values(
          ["o-old", "o-new"].map((state, index) => ({
            state,
            provider: "github",
            createdAt: at(1),
            expiresAt: expiry(index),
          })),
        ),
        db.insert(tables.webauthnChallenges).values(
          ["c-old", "c-new"].map((challenge, index) => ({
            challenge,
            ceremony: "registration",
            expiresAt: expiry(index),
          })),
        ),
        db.insert(tables.pendingMultiFactor).values(
          ["p-old", "p-new"].map((token, index) => ({
            token,
            userId: "u",
            createdAt: at(1),
            expiresAt: expiry(index),
          })),
        ),
        db.insert(tables.tokens).values(
          ["email-verification", "password-reset"].flatMap((purpose) =>
            ["old", "new"].map((age, index) => ({
              token: `${purpose}-${age}`,
              purpose,
              userId: "u",
              email: "a@example.com",
              createdAt: at(1),
              expiresAt: expiry(index),
            })),
          ),
        ),
        db.insert(tables.magicLinks).values(
          ["m-old", "m-new"].map((token, index) => ({
            token,
            email: "a@example.com",
            createdAt: at(1),
            expiresAt: expiry(index),
          })),
        ),
        db.insert(tables.emailOtps).values(
          ["sign-in", "verify"].map((purpose, index) => ({
            email: "a@example.com",
            purpose,
            otpHash: "hash",
            attempts: 0,
            createdAt: at(1),
            expiresAt: expiry(index),
          })),
        ),
        db.insert(tables.emailOtpFailures).values(
          ["sign-in", "verify"].map((purpose, index) => ({
            email: "a@example.com",
            purpose,
            failures: 1,
            // Just past the 25-hour retention, and just inside it.
            lastFailureAt: at(now - 25 * 3_600_000 + (index === 0 ? -1 : 1)),
          })),
        ),
        db.insert(tables.rateLimits).values([
          { key: "r-spent", count: 1, resetAt: at(now) },
          { key: "r-open", count: 1, resetAt: future },
          { key: "r-blocked", count: 1, resetAt: past, blockedUntil: future },
        ]),
        db.insert(tables.accountLockouts).values([
          { key: "l-ended", failures: 5, lockedUntil: now, lastAttemptAt: now - 1 },
          { key: "l-locked", failures: 5, lockedUntil: now + 1, lastAttemptAt: now - 1 },
          { key: "l-idle", failures: 1, lastAttemptAt: now - 86_400_001 },
          { key: "l-recent", failures: 1, lastAttemptAt: now - 1 },
          { key: "l-unstamped", failures: 1 },
        ]),
        db.insert(tables.ssfReceivedSets).values(
          ["j-old", "j-new"].map((jti, index) => ({
            issuer: "https://idp.example",
            jti,
            digest: "digest",
            expiresAt: expiry(index),
          })),
        ),
      ],
      { concurrency: 1 },
    ),
  );
});

const swept: Preset.PurgeExpiredResult = {
  sessions: 1,
  oauthStates: 1,
  webauthnChallenges: 1,
  pendingMultiFactor: 1,
  emailVerifications: 1,
  passwordResets: 1,
  magicLinks: 1,
  emailOtps: 1,
  emailOtpFailures: 1,
  rateLimits: 1,
  accountLockouts: 2,
  ssfReceivedSets: 1,
};
const nothing: Preset.PurgeExpiredResult = {
  sessions: 0,
  oauthStates: 0,
  webauthnChallenges: 0,
  pendingMultiFactor: 0,
  emailVerifications: 0,
  passwordResets: 0,
  magicLinks: 0,
  emailOtps: 0,
  emailOtpFailures: 0,
  rateLimits: 0,
  accountLockouts: 0,
  ssfReceivedSets: 0,
};

// Integration level: the sweep over the `auth_*` tables, on each engine.
engines
  .filter(({ tables }) => tables === Portable.tables)
  .forEach(({ label, database }) => {
    describe(`Preset.purgeExpired (${label})`, freshDatabase, () => {
      it.effect("deletes exactly the expired rows, once", () =>
        Effect.gen(function* () {
          yield* TestClock.setTime(now);
          yield* seed();
          expect(yield* Preset.purgeExpired()).toEqual(swept);
          expect(yield* Preset.purgeExpired()).toEqual(nothing);
          // The unstamped counter was stamped, so it outlives the first sweep.
          yield* TestClock.setTime(now + 86_400_001);
          expect((yield* Preset.purgeExpired()).accountLockouts).toBe(3);
        }).pipe(Effect.provide(database)),
      );

      it.effect("takes at most `limit` rows from each table", () =>
        Effect.gen(function* () {
          yield* TestClock.setTime(now);
          yield* seed();
          expect(yield* Preset.purgeExpired(undefined, { limit: 1 })).toEqual({
            ...swept,
            accountLockouts: 1,
          });
          expect(yield* Preset.purgeExpired(undefined, { limit: 1 })).toEqual({
            ...nothing,
            accountLockouts: 1,
          });
        }).pipe(Effect.provide(database)),
      );

      it.effect("refuses a limit that is not a positive integer", () =>
        Effect.gen(function* () {
          const error = yield* Effect.flip(Preset.purgeExpired(undefined, { limit: 0 }));
          expect(error.message).toContain("positive integer");
        }).pipe(Effect.provide(database)),
      );
    });
  });

// Integration level: a fresh database, and one the core's `Sql.migrate` made.
describe("Preset.migrate and drop", freshDatabase, () => {
  it("names every table, under the core's auth_* names", () => {
    expect(Preset.tableNames).toContain("auth_sessions");
    expect(Preset.tableNames.every((name) => name.startsWith("auth_"))).toBe(true);
  });

  it.effect(
    "PostgreSQL: creates the tables, then takes over a core database and records it",
    () =>
      Effect.gen(function* () {
        yield* Preset.migrate(PgMigrator);
        expect((yield* PgMigrator.plan(Preset.database)).statements).toEqual([]);
        yield* Preset.migrate(PgMigrator);
        expect(yield* PgMigrator.history(Preset.database)).toHaveLength(1);

        yield* Preset.drop;
        expect(yield* PgMigrator.history(Preset.database)).toEqual([]);
        const client = yield* SqlClient.SqlClient;
        const left = yield* client<{
          readonly name: string;
        }>`SELECT table_name AS name FROM information_schema.tables WHERE table_name LIKE 'auth\_%'`;
        expect(left).toEqual([]);
        yield* Preset.migrate(PgMigrator);
        expect((yield* PgMigrator.plan(Preset.database)).statements).toEqual([]);
      }).pipe(Effect.provide(PgliteClient.layer())),
    60_000,
  );

  it.effect(
    "PostgreSQL: moves a core database and baselines it",
    () =>
      Effect.gen(function* () {
        yield* Sql.migrate;
        yield* Preset.migrate(PgMigrator);
        expect((yield* PgMigrator.plan(Preset.database)).statements).toEqual([]);
        yield* Preset.migrate(PgMigrator);
        expect((yield* PgMigrator.plan(Preset.database)).statements).toEqual([]);
      }).pipe(Effect.provide(PgliteClient.layer())),
    60_000,
  );

  it.effect("layerMigrated makes the tables before its stores answer, and again on a restart", () =>
    Effect.gen(function* () {
      const user = yield* makeUser("first@example.com").pipe(
        Effect.provide(Preset.layerMigrated(SqliteOrm.Migrator)),
      );
      const found = yield* Effect.flatMap(Auth.UserStore.UserStore, (store) =>
        store.get(user.id),
      ).pipe(Effect.provide(Preset.layerMigrated(SqliteOrm.Migrator)));
      expect(Option.isSome(found)).toBe(true);
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  );

  it.effect("adds the version columns to a database moved before they existed", () =>
    Effect.gen(function* () {
      const client = yield* SqlClient.SqlClient;
      yield* Sql.migrate;
      const before = FromSql.statements("sqlite").filter(
        (statement) => !FromSql.versionStatements.includes(statement),
      );
      yield* Effect.forEach(before, (statement) => client.unsafe(statement), { concurrency: 1 });
      yield* Preset.migrate(SqliteOrm.Migrator);
      expect(
        yield* client`SELECT name FROM pragma_table_info('auth_teams') WHERE name = 'version'`,
      ).toHaveLength(1);
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  );

  it.effect(
    "PostgreSQL: adds the tables a database moved by an earlier release lacks",
    () =>
      Effect.gen(function* () {
        const client = yield* SqlClient.SqlClient;
        yield* Sql.migrate;
        yield* FromSql.migrate;
        const ssf = Preset.tableNames.filter((name) => name.startsWith("auth_ssf_"));
        expect(ssf).toHaveLength(4);
        yield* Effect.forEach(ssf, (name) => client`DROP TABLE ${client(name)}`, {
          concurrency: 1,
        });
        yield* Preset.migrate(PgMigrator);
        expect((yield* Catalog.verify(Preset.database)).differences).toEqual([]);
      }).pipe(Effect.provide(PgliteClient.layer())),
    60_000,
  );

  it.effect("SQLite: fresh, and moved from a core database", () =>
    Effect.gen(function* () {
      yield* Preset.migrate(SqliteOrm.Migrator);
      expect((yield* SqliteOrm.Migrator.plan(Preset.database)).statements).toEqual([]);
      yield* Preset.drop;
      const client = yield* SqlClient.SqlClient;
      const left = yield* client<{
        readonly name: string;
      }>`SELECT name FROM sqlite_master WHERE type = 'table' AND name GLOB 'auth_*'`;
      expect(left).toEqual([]);
      expect(yield* SqliteOrm.Migrator.history(Preset.database)).toEqual([]);
      yield* Effect.gen(function* () {
        yield* Sql.migrate;
        yield* Preset.migrate(SqliteOrm.Migrator);
        expect((yield* SqliteOrm.Migrator.plan(Preset.database)).statements).toEqual([]);
      }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" })));
    }).pipe(Effect.provide(SqliteClient.layer({ filename: ":memory:" }))),
  );
});

// Integration level: every store the preset provides, built on each engine.
describe("Preset.layer", freshDatabase, () => {
  engines
    .filter(({ tables }) => tables === Portable.tables)
    .forEach(({ label, database }) => {
      it.effect(`builds every store (${label})`, () =>
        Effect.gen(function* () {
          yield* Auth.SessionStore.SessionStore;
          yield* Auth.Admin.AdminUserStore;
          const store = yield* Auth.Email.EmailPasswordStore;
          const { user } = yield* store.createUser({ name: "Ada" });
          expect(user.name).toBe("Ada");
        }).pipe(Effect.provide(Preset.layer().pipe(Layer.provideMerge(database)))),
      );
    });
});
