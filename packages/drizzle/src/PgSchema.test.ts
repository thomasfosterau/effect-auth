/**
 * The exported table objects, the DDL they are equivalent to, and the custom
 * table names both must honour — checked against a real PostgreSQL engine
 * (PGlite — Postgres compiled to WASM, in-process, no server).
 */

import type { PGlite } from "@electric-sql/pglite";
import { getTableName } from "drizzle-orm";
import { drizzle, type PgliteDatabase } from "drizzle-orm/pglite";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import { afterAll, beforeAll, beforeEach, describe, expect } from "vite-plus/test";
import { it } from "@effect/vitest";
import * as Auth from "@thomasfosterau/effect-auth";
import { databaseLayer } from "./Database.ts";
import { layer } from "./Layers.ts";
import {
  defineTables,
  identifiersTable,
  migrationSql,
  migrationStatements,
  sessionsTable,
  type Tables,
  tables as defaultTables,
  usersTable,
} from "./PgSchema.ts";
import type { TableNames } from "./Schema.ts";
import { migratedPglite, truncate } from "./testing/PgliteTemplate.ts";

type StoreServices =
  | Auth.SessionStore.SessionStore
  | Auth.UserStore.UserStore
  | Auth.Identifier.IdentifierStore;

/** The custom names the first test binds every store to. */
const names: TableNames = {
  sessions: "app_sessions",
  users: "app_users",
  identifiers: "app_identifiers",
  apiKeys: "app_api_keys",
  rateLimits: "app_rate_limits",
  tokens: "app_tokens",
  organizations: "app_organizations",
  organizationMembers: "app_organization_members",
  organizationInvitations: "app_organization_invitations",
  teams: "app_teams",
  teamMembers: "app_team_members",
  organizationRoles: "app_organization_roles",
  organizationDomains: "app_organization_domains",
  deviceAuthorizations: "app_device_authorizations",
  auditRecords: "app_audit_records",
  auditCheckpoints: "app_audit_checkpoints",
  accountActivity: "app_account_activity",
};
const customTables = defineTables(names);

/**
 * The file's one in-memory Postgres, opened from the run's migrated template.
 * The template holds this package's default `effect_auth_*` tables,
 * and the stores here are bound to the custom names, so the file drops the
 * defaults and applies its own DDL on top. Emptied before each test.
 */
let client: PGlite;
let db: PgliteDatabase;

beforeAll(async () => {
  client = await migratedPglite();
  await client.exec(
    `DROP TABLE ${Record.values(defaultTables)
      .map((table) => getTableName(table))
      .join(", ")}`,
  );
  await Array.reduce(migrationStatements(names), Promise.resolve(), async (previous, statement) => {
    await previous;
    await client.exec(statement);
  });
  db = drizzle({ client });
});

afterAll(async () => {
  await client?.close();
});

beforeEach(async () => {
  await truncate(
    client,
    Record.values(customTables).map((table) => getTableName(table)),
  );
});

/** Run `build`'s program against all three stores under the custom names. */
const runWithCustomNames = <A, E>(
  build: (db: PgliteDatabase, tables: Tables) => Effect.Effect<A, E, StoreServices>,
) =>
  build(db, customTables).pipe(
    Effect.provide(layer(customTables).pipe(Layer.provide(databaseLayer(db)))),
  );

/** `information_schema.tables` rows, read for their names. */
const TableNameRows = Schema.Array(Schema.Struct({ table_name: Schema.String }));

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
  database: PgliteDatabase,
  tables: Tables,
  row: Partial<Tables["users"]["$inferInsert"]> = {},
): Effect.Effect<string> =>
  Effect.orDie(
    Effect.tryPromise({
      try: async () => {
        const id = row.id ?? "user-1";
        await database
          .insert(tables.users)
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

describe("Schema", () => {
  it.effect("drives every store from custom table names", () =>
    Effect.gen(function* () {
      const result = yield* runWithCustomNames((database, tables) =>
        Effect.gen(function* () {
          yield* seedUser(database, tables, { id: "user-1" });

          const sessions = yield* Auth.SessionStore.SessionStore;
          const users = yield* Auth.UserStore.UserStore;
          const identifiers = yield* Auth.Identifier.IdentifierStore;

          yield* sessions.create(makeSession({ attributes: { via: "custom" } }));
          yield* identifiers.create(identifier());

          const rows = yield* Effect.orDie(
            Effect.tryPromise({
              try: () =>
                database.execute(
                  `SELECT table_name FROM information_schema.tables
                 WHERE table_schema = 'public' ORDER BY table_name`,
                ),
              catch: (cause) => new Auth.Errors.AuthError({ message: "test setup failed", cause }),
            }),
          );
          const present = (yield* Effect.orDie(
            Schema.decodeUnknownEffect(TableNameRows)(rows.rows),
          )).map((row) => row.table_name);

          return {
            present,
            session: yield* sessions.get("session-1"),
            user: yield* users.get("user-1"),
            identifier: yield* identifiers.getByValue("email", "ada@example.com"),
          };
        }),
      );

      expect(result.present).toEqual([
        "app_account_activity",
        "app_api_keys",
        "app_audit_checkpoints",
        "app_audit_records",
        "app_device_authorizations",
        "app_identifiers",
        "app_organization_domains",
        "app_organization_invitations",
        "app_organization_members",
        "app_organization_roles",
        "app_organizations",
        "app_rate_limits",
        "app_sessions",
        "app_team_members",
        "app_teams",
        "app_tokens",
        "app_users",
      ]);
      expect(Option.getOrUndefined(result.session)?.attributes).toEqual({ via: "custom" });
      expect(Option.getOrUndefined(result.user)?.id).toBe("user-1");
      expect(Option.getOrUndefined(result.identifier)?.id).toBe("identifier-1");
    }),
  );

  it("emits DDL matching the requested table names", () => {
    const statements = migrationStatements();
    expect(statements).toHaveLength(37);
    expect(statements[0]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_users");
    expect(statements[1]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_sessions");
    expect(statements[3]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_identifiers");
    expect(statements[4]).toContain(
      "CREATE UNIQUE INDEX IF NOT EXISTS effect_auth_identifiers_type_value_key",
    );
    // No email columns on users: handles live in the identifiers table.
    expect(statements[0]).not.toContain("email");
    expect(statements[6]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_api_keys");
    expect(statements[7]).toContain(
      "CREATE UNIQUE INDEX IF NOT EXISTS effect_auth_api_keys_key_hash_key",
    );
    expect(statements[9]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_rate_limits");
    expect(statements[10]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_tokens");
    expect(statements[12]).toContain("CREATE TABLE IF NOT EXISTS effect_auth_organizations");
    // One verified claim per domain, enforced by a partial unique index.
    expect(statements[30]).toContain(
      "effect_auth_organization_domains_verified_domain_key ON effect_auth_organization_domains (domain) WHERE verification_state = 'verified'",
    );

    const custom = migrationSql({ users: "app_users" });
    expect(custom).toContain("CREATE TABLE IF NOT EXISTS app_users");
    expect(custom).toContain("CREATE TABLE IF NOT EXISTS effect_auth_sessions");
    expect(custom.endsWith(";\n")).toBe(true);
  });

  it("names the exported tables effect_auth_* and honours per-table overrides", () => {
    expect([
      getTableName(sessionsTable),
      getTableName(usersTable),
      getTableName(identifiersTable),
    ]).toEqual(["effect_auth_sessions", "effect_auth_users", "effect_auth_identifiers"]);
    expect(sessionsTable).toBe(defaultTables.sessions);

    const custom = defineTables({ sessions: "app_sessions" });
    expect(getTableName(custom.sessions)).toBe("app_sessions");
    // Unspecified names keep their defaults.
    expect(getTableName(custom.users)).toBe("effect_auth_users");
  });
});
