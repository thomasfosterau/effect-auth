/**
 * The stores' database on each engine this package supports, in-process: a
 * PGlite PostgreSQL and a `node:sqlite` SQLite, each migrated from this
 * package's tables. Never published.
 */

import { PgliteClient } from "@effect/sql-pglite";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as ManagedRuntime from "effect/ManagedRuntime";
import type * as SqlClient from "effect/sql/SqlClient";
import { Client, Database } from "@thomasfosterau/effect-orm";
import * as PgMigrator from "@thomasfosterau/effect-orm-pg/Migrator";
import * as SqliteOrm from "@thomasfosterau/effect-orm-sqlite";
import * as SqliteClient from "@thomasfosterau/effect-orm-sqlite/Client";
import { type AnyClient, OrmDatabase } from "../Database.ts";
import * as Pg from "../Pg.ts";
import * as Portable from "../Portable.ts";
import * as Sqlite from "../Sqlite.ts";

const pgDatabase = Database.make("auth", Pg.tables.group);
const sqliteDatabase = Database.make("auth", Sqlite.tables.group);
const portableDatabase = Database.make("auth", Portable.tables.group);

const handle = <E1, E2, R>(
  migrate: Effect.Effect<unknown, E1, R>,
  client: Effect.Effect<AnyClient, E2, R>,
): Layer.Layer<OrmDatabase, E1 | E2, R> =>
  Layer.effect(
    OrmDatabase,
    Effect.andThen(migrate, client).pipe(
      Effect.map((db) => ({ client: Effect.succeed(db), replicaReads: false })),
    ),
  );

/** `OrmDatabase` over a fresh PGlite database, after `migrate`. */
export const pgDatabaseLayer = <E1, E2>(
  migrate: Effect.Effect<unknown, E1, SqlClient.SqlClient>,
  client: Effect.Effect<AnyClient, E2, SqlClient.SqlClient>,
): Layer.Layer<OrmDatabase> =>
  handle(migrate, client).pipe(Layer.provide(PgliteClient.layer()), Layer.orDie);

/** `OrmDatabase` over a fresh in-memory SQLite database, after `migrate`. */
const sqliteDatabaseLayer = <E1, E2>(
  migrate: Effect.Effect<unknown, E1, SqlClient.SqlClient>,
  client: Effect.Effect<AnyClient, E2, SqlClient.SqlClient>,
): Layer.Layer<OrmDatabase> =>
  handle(migrate, client).pipe(
    Layer.provide(SqliteClient.layer({ filename: ":memory:" })),
    Layer.orDie,
  );

const pgLayer = pgDatabaseLayer(PgMigrator.apply(pgDatabase), Client.make(pgDatabase));
const sqliteLayer = sqliteDatabaseLayer(
  SqliteOrm.Migrator.apply(sqliteDatabase),
  Client.make(sqliteDatabase),
);

const portablePgLayer = pgDatabaseLayer(
  PgMigrator.apply(portableDatabase),
  Client.make(portableDatabase),
);
const portableSqliteLayer = sqliteDatabaseLayer(
  SqliteOrm.Migrator.apply(portableDatabase),
  Client.make(portableDatabase),
);

/** The engines, by label, for a suite to run on each. */
export const engines = [
  { label: "PostgreSQL", tables: Pg.tables, database: pgLayer },
  { label: "SQLite", tables: Sqlite.tables, database: sqliteLayer },
  { label: "PostgreSQL (auth_*)", tables: Portable.tables, database: portablePgLayer },
  { label: "SQLite (auth_*)", tables: Portable.tables, database: portableSqliteLayer },
] as const;

/** A runtime over `stores` and one engine's database, shared by a file's cases. */
export const runtime = <ROut>(
  stores: Layer.Layer<ROut, never, OrmDatabase>,
  database: Layer.Layer<OrmDatabase>,
) => ManagedRuntime.make(Layer.provideMerge(stores, database));
