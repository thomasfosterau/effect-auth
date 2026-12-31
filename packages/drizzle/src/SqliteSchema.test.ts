/**
 * The whole package exercised a second time, against a real SQLite engine.
 *
 * `better-sqlite3` is the reference synchronous driver: it runs in-process with
 * no server, and — unlike the PostgreSQL suites — it puts the *sync* result kind
 * through the seam, which is the case most likely to break a `.execute()`-based
 * abstraction. The store code under test is byte-for-byte the code the PGlite
 * suites run; only `Sqlite.tables` and the handle differ.
 *
 * The assertions deliberately mirror the PostgreSQL suites, because that is the
 * claim being made: epoch-millisecond integers behave like `timestamptz`,
 * JSON-mode `text` behaves like `jsonb`, `0`/`1` behaves like `boolean`, and the
 * `(type, value)` unique index still drives `Auth.Identifier.claimIdentifier`.
 */

import Database from "better-sqlite3";
import type { Logger } from "drizzle-orm";
import { drizzle, type BetterSQLite3Database } from "drizzle-orm/better-sqlite3";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Schema from "effect/Schema";
import { assert, afterEach, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import { databaseLayer } from "./Database.ts";
import { layer } from "./Layers.ts";
import {
  getIdentifierByValue,
  getSession,
  getUser,
  layer as requestsLayer,
  listIdentifiersByUser,
  type AuthRequests,
} from "./Requests.ts";
import { defineTables, migrationStatements, tables, type Tables } from "./SqliteSchema.ts";
import { identifierStoreContract } from "@thomasfosterau/effect-auth-adapter-testing/IdentifierStoreContract";
import { conformance } from "@thomasfosterau/effect-auth-adapter-testing/Conformance";
import * as Testing from "@thomasfosterau/effect-auth/testing";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

type StoreServices =
  | Auth.SessionStore.SessionStore
  | Auth.UserStore.UserStore
  | Auth.Identifier.IdentifierStore;

interface QueryLog {
  readonly logger: Logger;
  readonly reset: () => void;
  /** Every `SELECT` this program sent to `table`. */
  readonly selectsOn: (table: string) => ReadonlyArray<string>;
}

const makeQueryLog = (): QueryLog => {
  let queries: Array<string> = [];
  return {
    logger: {
      logQuery: (query) => {
        queries.push(query);
      },
    },
    reset: () => {
      queries = [];
    },
    selectsOn: (table) =>
      queries.filter((query) => query.startsWith("select") && query.includes(`"${table}"`)),
  };
};

/**
 * Fresh in-memory SQLite + the exported DDL + a query-counting drizzle handle,
 * closed afterwards.
 */
const withDatabase = async <A>(
  use: (
    db: BetterSQLite3Database,
    log: QueryLog,
    activeTables: Tables,
    client: Database.Database,
  ) => Promise<A>,
  names?: Parameters<typeof defineTables>[0],
): Promise<A> => {
  const client = new Database(":memory:");
  const migrateAndUse = async (): Promise<A> => {
    Array.forEach(migrationStatements(names), (statement) => {
      client.exec(statement);
    });
    const log = makeQueryLog();
    return await use(
      drizzle({ client, logger: log.logger }),
      log,
      names === undefined ? tables : defineTables(names),
      client,
    );
  };
  return await migrateAndUse().finally(() => client.close());
};

/** Run a program against all three stores on a fresh SQLite database. */
const runStores = <A, E>(
  build: (
    db: BetterSQLite3Database,
    activeTables: Tables,
    client: Database.Database,
  ) => Effect.Effect<A, E, StoreServices>,
  names?: Parameters<typeof defineTables>[0],
): Promise<A> =>
  withDatabase(
    (db, _log, activeTables, client) =>
      Effect.runPromise(
        build(db, activeTables, client).pipe(
          Effect.provide(layer(activeTables).pipe(Layer.provide(databaseLayer(db)))),
        ),
      ),
    names,
  );

/**
 * Run a program against a single {@link requestsLayer} build — one build, so
 * one set of resolvers, which is what makes batching possible at all.
 */
const runRequests = <A, E>(
  db: BetterSQLite3Database,
  activeTables: Tables,
  program: Effect.Effect<A, E, AuthRequests>,
): Promise<A> =>
  Effect.runPromise(
    program.pipe(
      Effect.provide(requestsLayer(activeTables).pipe(Layer.provide(databaseLayer(db)))),
    ),
  );

const at = (offsetMs: number): DateTime.Utc =>
  DateTime.add(DateTime.makeUnsafe("2026-01-01T00:00:00.000Z"), { milliseconds: offsetMs });

const date = (offsetMs: number): Date => DateTime.toDateUtc(at(offsetMs));

const makeSession = (overrides: Partial<Auth.Types.Session> = {}): Auth.Types.Session => ({
  id: "session-1",
  userId: "user-1",
  expiresAt: at(60_000),
  createdAt: at(0),
  lastActivityAt: at(0),
  attributes: {},
  ...overrides,
});

const identifier = (
  overrides: Partial<Auth.Identifier.Identifier> = {},
): Auth.Identifier.Identifier => ({
  id: "identifier-1",
  userId: "user-1",
  type: "email",
  value: "ada@example.com",
  verified: false,
  createdAt: at(0),
  ...overrides,
});

/** Insert a user row directly — `UserStore` is read-only by contract. */
const seedUser = (
  db: BetterSQLite3Database,
  activeTables: Tables,
  row: Partial<Tables["users"]["$inferInsert"]> = {},
): Effect.Effect<string> =>
  Effect.orDie(
    Effect.tryPromise({
      try: async () => {
        const id = row.id ?? "user-1";
        await db
          .insert(activeTables.users)
          .values({
            id,
            name: null,
            image: null,
            passwordHash: null,
            attributes: {},
            createdAt: date(0),
            updatedAt: date(0),
            ...row,
          })
          .execute();
        return id;
      },
      catch: (cause) => new Auth.Errors.AuthError({ message: "test setup failed", cause }),
    }),
  );

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

describe("SQLite / SessionStore", () => {
  it.effect("round-trips a session through create/get/update/delete", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runStores(() =>
          Effect.gen(function* () {
            const store = yield* Auth.SessionStore.SessionStore;
            const session = makeSession({ attributes: { device: "laptop" } });

            const created = yield* store.create(session);
            const loaded = yield* store.get(session.id);
            const updated = yield* store.update({
              ...session,
              expiresAt: at(120_000),
              lastActivityAt: at(30_000),
              attributes: { device: "phone" },
            });
            const reloaded = yield* store.get(session.id);
            yield* store.delete(session.id);
            const afterDelete = yield* store.get(session.id);

            return { created, loaded, updated, reloaded, afterDelete };
          }),
        ),
      );

      expect(result.created).toEqual(makeSession({ attributes: { device: "laptop" } }));
      // Epoch-millisecond integers come back as the exact `Date` that went in.
      expect(Option.getOrUndefined(result.loaded)?.createdAt).toEqual(at(0));
      expect(Option.getOrUndefined(result.loaded)?.expiresAt).toEqual(at(60_000));
      expect(Option.getOrUndefined(result.loaded)?.attributes).toEqual({ device: "laptop" });
      expect(result.updated.attributes).toEqual({ device: "phone" });
      expect(Option.getOrUndefined(result.reloaded)?.expiresAt).toEqual(at(120_000));
      expect(Option.getOrUndefined(result.reloaded)?.lastActivityAt).toEqual(at(30_000));
      expect(Option.getOrUndefined(result.reloaded)?.attributes).toEqual({ device: "phone" });
      expect(Option.isNone(result.afterDelete)).toBe(true);
    }),
  );

  it.effect("round-trips nested attribute bags through JSON-mode text", () =>
    Effect.gen(function* () {
      const attributes = {
        device: "laptop",
        count: 42,
        ratio: 0.5,
        active: true,
        missing: null,
        roles: ["admin", "editor"],
        nested: { ip: "10.0.0.1", tags: [1, 2, 3] },
      };

      const result = yield* Effect.promise(() =>
        runStores(() =>
          Effect.gen(function* () {
            const store = yield* Auth.SessionStore.SessionStore;
            yield* store.create(makeSession({ attributes }));
            yield* store.create(makeSession({ id: "session-2", attributes: {} }));

            return {
              rich: yield* store.get("session-1"),
              empty: yield* store.get("session-2"),
            };
          }),
        ),
      );

      expect(Option.getOrUndefined(result.rich)?.attributes).toEqual(attributes);
      expect(Option.getOrUndefined(result.empty)?.attributes).toEqual({});
    }),
  );

  it.effect("returns null on a miss, no-ops absent deletes, and scopes deleteByUserId", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runStores(() =>
          Effect.gen(function* () {
            const store = yield* Auth.SessionStore.SessionStore;
            const missing = yield* store.get("nope");
            yield* store.delete("nope");
            yield* store.deleteByUserId("nobody");

            yield* store.create(makeSession({ id: "b", createdAt: at(2000) }));
            yield* store.create(makeSession({ id: "a", createdAt: at(1000) }));
            yield* store.create(makeSession({ id: "c", createdAt: at(3000) }));
            yield* store.create(makeSession({ id: "other", userId: "user-2" }));

            const listed = yield* store.listByUserId("user-1");
            yield* store.deleteByUserId("user-1");

            return {
              missing,
              listed,
              afterDelete: yield* store.listByUserId("user-1"),
              untouched: yield* store.listByUserId("user-2"),
            };
          }),
        ),
      );

      expect(Option.isNone(result.missing)).toBe(true);
      expect(result.listed.map((session) => session.id)).toEqual(["a", "b", "c"]);
      expect(result.afterDelete).toEqual([]);
      expect(result.untouched.map((session) => session.id)).toEqual(["other"]);
    }),
  );
});

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

describe("SQLite / UserStore", () => {
  it.effect("maps rows to users, omitting absent optional fields", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runStores((db, activeTables) =>
          Effect.gen(function* () {
            yield* seedUser(db, activeTables, {
              id: "full",
              name: "Ada",
              image: "https://example.com/a.png",
              attributes: { plan: "pro", flags: { beta: true } },
              createdAt: date(0),
              updatedAt: date(5000),
            });
            yield* seedUser(db, activeTables, { id: "bare" });

            const store = yield* Auth.UserStore.UserStore;

            return {
              full: yield* store.get("full"),
              bare: yield* store.get("bare"),
              missing: yield* store.get("ghost"),
            };
          }),
        ),
      );

      expect(result.full).toEqual(
        Option.some({
          id: "full",
          name: "Ada",
          image: "https://example.com/a.png",
          createdAt: at(0),
          updatedAt: at(5000),
          attributes: { plan: "pro", flags: { beta: true } },
        }),
      );
      expect(result.bare).toEqual(
        Option.some({
          id: "bare",
          createdAt: at(0),
          updatedAt: at(0),
          attributes: {},
        }),
      );
      expect(Option.exists(result.bare, (found) => "name" in found)).toBe(false);
      expect(Option.exists(result.bare, (found) => "image" in found)).toBe(false);
      expect(Option.isNone(result.missing)).toBe(true);
    }),
  );
});

// ---------------------------------------------------------------------------
// Identifiers
// ---------------------------------------------------------------------------

describe("SQLite / IdentifierStore", () => {
  it.effect("creates, resolves by (type, value), lists by createdAt and deletes", () =>
    Effect.gen(function* () {
      const result = yield* Effect.promise(() =>
        runStores(() =>
          Effect.gen(function* () {
            const store = yield* Auth.Identifier.IdentifierStore;
            const created = yield* store.create(identifier());
            yield* store.create(
              identifier({
                id: "identifier-2",
                type: "username",
                value: "ada",
                createdAt: at(1000),
              }),
            );
            yield* store.create(
              identifier({ id: "identifier-3", value: "b@example.com", createdAt: at(2000) }),
            );
            yield* store.create(
              identifier({ id: "other", userId: "user-2", value: "z@example.com" }),
            );

            const byEmail = yield* store.getByValue("email", "ada@example.com");
            const byUsername = yield* store.getByValue("username", "ada");
            // Same value, different type — the unique key is the pair.
            const crossType = yield* store.getByValue("phone", "ada@example.com");
            const missing = yield* store.getByValue("email", "nobody@example.com");

            const listed = yield* store.listByUser("user-1");
            yield* store.delete("identifier-3");
            yield* store.delete("never-existed");
            const afterSingle = yield* store.listByUser("user-1");
            yield* store.deleteByUser("user-1");
            yield* store.deleteByUser("ghost");

            return {
              created,
              byEmail,
              byUsername,
              crossType,
              missing,
              listed,
              afterSingle,
              afterBulk: yield* store.listByUser("user-1"),
              kept: yield* store.listByUser("user-2"),
            };
          }),
        ),
      );

      expect(result.created).toEqual(identifier());
      expect(result.byEmail).toEqual(Option.some(identifier()));
      // `verified` survives the 0/1 round trip as a real boolean...
      expect(Option.getOrUndefined(result.byEmail)?.verified).toBe(false);
      // ...and a NULL `verified_at` is omitted, not surfaced as null.
      expect(Option.exists(result.byEmail, (found) => "verifiedAt" in found)).toBe(false);
      expect(Option.getOrUndefined(result.byUsername)?.id).toBe("identifier-2");
      expect(Option.isNone(result.crossType)).toBe(true);
      expect(Option.isNone(result.missing)).toBe(true);
      expect(result.listed.map((row) => row.id)).toEqual([
        "identifier-1",
        "identifier-2",
        "identifier-3",
      ]);
      expect(result.afterSingle.map((row) => row.id)).toEqual(["identifier-1", "identifier-2"]);
      expect(result.afterBulk).toEqual([]);
      expect(result.kept.map((row) => row.id)).toEqual(["other"]);
    }),
  );

  it.effect(
    "rejects a duplicate (type, value) with AuthError, which claimIdentifier reads as taken",
    () =>
      Effect.gen(function* () {
        const result = yield* Effect.promise(() =>
          runStores(() =>
            Effect.gen(function* () {
              const store = yield* Auth.Identifier.IdentifierStore;
              yield* store.create(identifier());

              const duplicate = yield* Effect.flip(
                store.create(identifier({ id: "identifier-2", userId: "user-2" })),
              );
              const claim = yield* Effect.flip(
                Auth.Identifier.claimIdentifier(
                  store,
                  identifier({ id: "identifier-3", userId: "user-2" }),
                ),
              );
              const free = yield* Auth.Identifier.claimIdentifier(
                store,
                identifier({ id: "identifier-4", userId: "user-2", value: "grace@example.com" }),
              );

              return {
                duplicate,
                claim,
                free,
                owner: yield* store.getByValue("email", "ada@example.com"),
              };
            }),
          ),
        );

        expect(result.duplicate._tag).toBe("AuthError");
        expect(result.duplicate.message).toBe("drizzle identifier.create failed");
        expect(result.duplicate.cause).toBeDefined();

        expect(result.claim._tag).toBe("IdentifierTakenError");
        assert.instanceOf(result.claim, Auth.Identifier.IdentifierTakenError);
        expect(result.claim.identifierType).toBe("email");

        expect(result.free.id).toBe("identifier-4");
        // The loser never overwrote the original owner.
        expect(Option.getOrUndefined(result.owner)?.userId).toBe("user-1");
      }),
  );

  it.effect("setVerified stamps the timestamp and returns null for an unknown id", () =>
    Effect.gen(function* () {
      // MySQL has no `RETURNING`, so the store updates and then re-reads. That
      // path has to behave identically here to the PostgreSQL suite's.
      const result = yield* Effect.promise(() =>
        runStores(() =>
          Effect.gen(function* () {
            const store = yield* Auth.Identifier.IdentifierStore;
            yield* store.create(identifier());
            const verified = yield* store.setVerified("identifier-1", at(9000));

            return {
              verified,
              reloaded: yield* store.getByValue("email", "ada@example.com"),
              unknown: yield* store.setVerified("ghost", at(9000)),
            };
          }),
        ),
      );

      expect(Option.getOrUndefined(result.verified)?.verified).toBe(true);
      expect(Option.getOrUndefined(result.verified)?.verifiedAt).toEqual(at(9000));
      expect(Option.getOrUndefined(result.reloaded)?.verified).toBe(true);
      expect(Option.getOrUndefined(result.reloaded)?.verifiedAt).toEqual(at(9000));
      expect(Option.isNone(result.unknown)).toBe(true);
    }),
  );
});

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

describe("SQLite / Schema", () => {
  it.effect("drives every store from custom table names", () =>
    Effect.gen(function* () {
      const names = {
        sessions: "app_sessions",
        users: "app_users",
        identifiers: "app_identifiers",
      };

      const result = yield* Effect.promise(() =>
        runStores(
          (db, activeTables, client) =>
            Effect.gen(function* () {
              yield* seedUser(db, activeTables, { id: "user-1" });

              const sessions = yield* Auth.SessionStore.SessionStore;
              const users = yield* Auth.UserStore.UserStore;
              const identifiers = yield* Auth.Identifier.IdentifierStore;

              yield* sessions.create(makeSession({ attributes: { via: "custom" } }));
              yield* identifiers.create(identifier());

              const rows = yield* Effect.sync(() =>
                client
                  .prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
                  )
                  .all(),
              );
              const present = (yield* Effect.orDie(
                Schema.decodeUnknownEffect(Schema.Array(Schema.Struct({ name: Schema.String })))(
                  rows,
                ),
              )).map((row) => row.name);

              return {
                present,
                session: yield* sessions.get("session-1"),
                user: yield* users.get("user-1"),
                identifier: yield* identifiers.getByValue("email", "ada@example.com"),
              };
            }),
          names,
        ),
      );

      // The tables the names leave out keep their defaults.
      expect(result.present).toEqual([
        "app_identifiers",
        "app_sessions",
        "app_users",
        "effect_auth_account_activity",
        "effect_auth_api_keys",
        "effect_auth_audit_checkpoints",
        "effect_auth_audit_records",
        "effect_auth_device_authorizations",
        "effect_auth_organization_domains",
        "effect_auth_organization_invitations",
        "effect_auth_organization_members",
        "effect_auth_organization_roles",
        "effect_auth_organizations",
        "effect_auth_rate_limits",
        "effect_auth_team_members",
        "effect_auth_teams",
        "effect_auth_tokens",
      ]);
      expect(Option.getOrUndefined(result.session)?.attributes).toEqual({ via: "custom" });
      expect(Option.getOrUndefined(result.user)?.id).toBe("user-1");
      expect(Option.getOrUndefined(result.identifier)?.id).toBe("identifier-1");
    }),
  );

  it("emits SQLite DDL matching the requested table names", () => {
    const statements = migrationStatements();
    expect(statements).toHaveLength(37);
    expect(statements[0]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_users");
    expect(statements[6]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_api_keys");
    expect(statements[9]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_rate_limits");
    expect(statements[10]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_tokens");
    expect(statements[12]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_organizations");
    // One verified claim per domain, enforced by a partial unique index.
    expect(statements[30]).toContain(
      "effect_auth_organization_domains_verified_domain_key ON effect_auth_organization_domains (domain) WHERE verification_state = 'verified'",
    );
    // Instants are epoch-millisecond integers, bags are JSON text, flags are 0/1.
    expect(statements[0]).toContain("created_at INTEGER NOT NULL");
    expect(statements[0]).toContain("attributes TEXT NOT NULL DEFAULT '{}'");
    expect(statements[3]).toContain("verified INTEGER NOT NULL DEFAULT 0");
    expect(statements[4]).toContain(
      "CREATE UNIQUE INDEX IF NOT EXISTS effect_auth_identifiers_type_value_key",
    );
    // No email columns on users: handles live in the identifiers table.
    expect(statements[0]).not.toContain("email");
  });
});

// ---------------------------------------------------------------------------
// Batched reads
// ---------------------------------------------------------------------------

describe("SQLite / Requests", () => {
  it("batches every read path into one query per resolver", async () => {
    await withDatabase(async (db, log, activeTables) => {
      await db
        .insert(activeTables.users)
        .values([
          {
            id: "user-1",
            name: "name-user-1",
            image: null,
            passwordHash: "argon2id$hash",
            attributes: {},
            createdAt: date(0),
            updatedAt: date(0),
          },
          {
            id: "user-2",
            name: "name-user-2",
            image: null,
            passwordHash: null,
            attributes: {},
            createdAt: date(0),
            updatedAt: date(0),
          },
        ])
        .execute();
      await db
        .insert(activeTables.sessions)
        .values({
          id: "session-1",
          userId: "user-1",
          expiresAt: date(60_000),
          createdAt: date(0),
          lastActivityAt: date(0),
          attributes: { device: "laptop" },
        })
        .execute();
      await db
        .insert(activeTables.identifiers)
        .values([
          {
            id: "email-1",
            userId: "user-1",
            type: "email",
            value: "ada@example.com",
            verified: false,
            verifiedAt: null,
            createdAt: date(1000),
          },
          {
            id: "name-1",
            userId: "user-1",
            type: "username",
            value: "ada",
            verified: false,
            verifiedAt: null,
            createdAt: date(2000),
          },
        ])
        .execute();
      log.reset();

      const program = Effect.all(
        [
          Effect.all([getUser("user-1"), getUser("user-1"), getUser("user-2"), getUser("ghost")], {
            concurrency: "unbounded",
          }),
          getSession("session-1"),
          getSession("nope"),
          Effect.all(
            [
              getIdentifierByValue("email", "ada@example.com"),
              getIdentifierByValue("username", "ada"),
              getIdentifierByValue("phone", "ada@example.com"),
            ],
            { concurrency: "unbounded" },
          ),
          listIdentifiersByUser("user-1"),
          listIdentifiersByUser("ghost"),
        ],
        { concurrency: "unbounded" },
      );

      const [users, session, missingSession, byValue, mine, none] = await runRequests(
        db,
        activeTables,
        program,
      );

      // One query per resolver: users (four reads), sessions, identifiers-by-pair
      // and identifiers-by-user.
      expect(log.selectsOn("effect_auth_users")).toHaveLength(1);
      expect(log.selectsOn("effect_auth_sessions")).toHaveLength(1);
      expect(log.selectsOn("effect_auth_identifiers")).toHaveLength(2);

      expect(users.map((user) => Option.getOrUndefined(user)?.id ?? null)).toEqual([
        "user-1",
        "user-1",
        "user-2",
        null,
      ]);
      expect(Option.getOrUndefined(users[0])?.name).toBe("name-user-1");
      expect(Option.getOrUndefined(session)?.attributes).toEqual({ device: "laptop" });
      expect(Option.isNone(missingSession)).toBe(true);
      expect(byValue.map((row) => Option.getOrUndefined(row)?.id ?? null)).toEqual([
        "email-1",
        "name-1",
        null,
      ]);
      expect(mine.map((row) => row.id)).toEqual(["email-1", "name-1"]);
      expect(none).toEqual([]);
    });
  });
});

// The shared IdentifierStore contract, run against the multi-identifier
// store on SQLite as well as on PostgreSQL: a fresh database per test.
describe("SQLite / IdentifierStore contract", () => {
  let client: Database.Database;
  let db: BetterSQLite3Database;

  beforeEach(() => {
    client = new Database(":memory:");
    Array.forEach(migrationStatements(), (statement) => {
      client.exec(statement);
    });
    db = drizzle({ client });
  });

  afterEach(() => {
    client.close();
  });

  identifierStoreContract("IdentifierStore (multi-identifier) SQLite", {
    run: <A, E>(build: () => Effect.Effect<A, E, Auth.Identifier.IdentifierStore>): Promise<A> =>
      Effect.runPromise(
        build().pipe(Effect.provide(layer(tables).pipe(Layer.provide(databaseLayer(db))))),
      ),
    seedUsers: async () => {},
  });

  // The core's published IdentifierStore suite, over the same store.
  conformance(
    "IdentifierStore (multi-identifier) SQLite",
    Testing.identifierStoreConformance(),
    (effect) =>
      Effect.runPromise(
        effect.pipe(Effect.provide(layer(tables).pipe(Layer.provide(databaseLayer(db))))),
      ),
  );
});
