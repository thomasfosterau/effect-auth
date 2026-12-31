/**
 * `AuthSchema`: an Alchemy Action that brings a `Cloudflare.D1.Database` onto
 * effect-auth-orm's `auth_*` preset on deploy, with effect-orm's SQLite
 * migrator, beside the application's own migrations. A database an earlier
 * `@thomasfosterau/effect-auth/sql` deploy created is moved first. An Action
 * has no delete, so the tables go only with the database.
 *
 * @example
 * ```ts
 * const db = yield* Cloudflare.D1.Database("auth-db");
 * yield* AuthSchema("auth-schema", db).pipe(Effect.provide(Cloudflare.D1.QueryDatabaseLocal));
 * ```
 */

import type { Database } from "@alchemy.run/cloudflare/D1/Database";
import { QueryDatabase } from "@alchemy.run/cloudflare/D1/QueryDatabase";
import { Action } from "alchemy/Action";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import { SqlClient, type SqlError } from "effect/sql";
import * as Preset from "@thomasfosterau/effect-auth-orm/Preset";
import { Snapshot } from "@thomasfosterau/effect-orm";
import * as Migrator from "@thomasfosterau/effect-orm-sqlite/Migrator";
import * as D1Client from "./D1Client.ts";

/** Every table the effect-auth schema creates (effect-auth-orm's preset), sorted. */
export const authTableNames: readonly string[] = Preset.tableNames;

/** The Action's Alchemy type tag. */
export const AUTH_SCHEMA_TYPE = "effect-auth::D1AuthSchema";

/** The input the engine hashes: a change to either re-runs the Action. */
export interface AuthSchemaInput {
  /** The target database's id, so a replaced database is migrated again. */
  readonly databaseId: string;
  /** The preset's effect-orm snapshot, as JSON, so a schema change is applied. */
  readonly schema: string;
}

/** What a run of the {@link AuthSchema} Action outputs. */
export interface AuthSchemaAttributes {
  /** The auth tables observed in the database after applying, sorted. */
  readonly tables: readonly string[];
  /** Number of effect-orm migrations recorded for the schema. */
  readonly migrations: number;
  /** Epoch milliseconds at which the schema was last applied. */
  readonly appliedAt: number;
}

/**
 * The auth tables that currently exist, sorted. `_` is escaped so the `LIKE`
 * pattern matches a literal underscore and never the application's own tables.
 */
const listAuthTables: () => Effect.Effect<
  readonly string[],
  SqlError.SqlError,
  SqlClient.SqlClient
> = Effect.fn("AuthSchema.listAuthTables")(function* () {
  const sql = yield* SqlClient.SqlClient;
  const rows = yield* sql<{ readonly name: string }>`
      SELECT name FROM sqlite_master
      WHERE type = 'table' AND name LIKE ${"auth\\_%"} ESCAPE '\\'
      ORDER BY name`;

  return rows.map((row) => row.name);
});

/**
 * Apply the effect-auth schema to `database` on deploy, as an Alchemy Action
 * with logical id `id`. Yield it in an Alchemy program with a
 * `Cloudflare.D1.QueryDatabase` provided (`Cloudflare.D1.QueryDatabaseLocal`
 * on deploy); it outputs the {@link AuthSchemaAttributes} of the run.
 *
 * Each call declares its own Action, so one stack can apply the schema to
 * several databases under distinct ids. Its type (`effect-auth::D1AuthSchema`)
 * differs from the Postgres package's resource.
 */
export const AuthSchema = (id: string, database: Database) =>
  Action(
    AUTH_SCHEMA_TYPE,
    Effect.gen(function* () {
      const db = yield* QueryDatabase(database);

      return (_input: AuthSchemaInput) =>
        Effect.gen(function* () {
          yield* Preset.migrate(Migrator);
          const tables = yield* listAuthTables();
          const history = yield* Migrator.history(Preset.database);
          const appliedAt = yield* Clock.currentTimeMillis;

          return { tables, migrations: history.length, appliedAt } satisfies AuthSchemaAttributes;
        }).pipe(Effect.provide(D1Client.layer({ db })));
    }),
  )(id, {
    databaseId: database.databaseId,
    schema: Schema.encodeSync(Schema.fromJsonString(Schema.Unknown))(
      Snapshot.fromDatabase(Preset.database, Migrator.renderer.dialect),
    ),
  });
