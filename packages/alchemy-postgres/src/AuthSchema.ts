/**
 * `AuthSchema`: an Alchemy v2 resource that brings a Postgres database onto
 * effect-auth-orm's `auth_*` preset with effect-orm's migrator, moving the
 * tables an earlier `@thomasfosterau/effect-auth/sql` deploy created. The database is given to the provider, never as a prop, because
 * props persist as plain data and a destroy runs from them. Tables survive
 * teardown unless `dropOnDelete` is set.
 *
 * @example The database goes to the provider
 * ```ts
 * providers: Layer.mergeAll(AuthSchemaProvider({ database: database(url) }))
 * const schema = yield* AuthSchema("auth-schema", { dropOnDelete: true });
 * ```
 */

import * as Clock from "effect/Clock";
import * as Schema from "effect/Schema";
import * as Effect from "effect/Effect";
import type * as Layer from "effect/Layer";
import * as Array from "effect/Array";
import * as Record from "effect/Record";
import { SqlClient, SqlError } from "effect/sql";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Preset from "@thomasfosterau/effect-auth-orm/Preset";
import * as Migrator from "@thomasfosterau/effect-orm-pg/Migrator";
import * as Provider from "alchemy/Provider";
import { Resource } from "alchemy/Resource";

/** Every table the effect-auth schema creates (effect-auth-orm's preset), sorted. */
export const authTableNames: readonly string[] = Preset.tableNames;

/**
 * The name a single-database {@link AuthSchemaProvider} registers its database
 * under, and the one {@link AuthSchemaProps.database} defaults to.
 */
export const DEFAULT_DATABASE = "default";

/** Input props for the {@link AuthSchema} resource. */
export interface AuthSchemaProps {
  /**
   * Which of the provider's databases to reconcile — the key used in
   * `AuthSchemaProvider({ databases: { … } })`. Omit it for the
   * single-database form (`AuthSchemaProvider({ database })`), which
   * registers under {@link DEFAULT_DATABASE}.
   *
   * This is a *name*, not a database: props are persisted to state and a
   * destroy replays them, so they may only hold plain data.
   */
  readonly database?: string;
  /**
   * When `true`, deleting this resource drops every auth table (destroying all
   * auth data). Defaults to `false` so a stack teardown leaves the data in
   * place — the safe choice for a shared database.
   */
  readonly dropOnDelete?: boolean;
}

/** Output attributes returned by the {@link AuthSchema} resource. */
export interface AuthSchemaAttributes {
  /** The auth tables observed in the database after reconciling, sorted. */
  readonly tables: readonly string[];
  /** Number of effect-orm migrations recorded for the schema. */
  readonly migrations: number;
  /** Epoch milliseconds at which the schema was last reconciled. */
  readonly appliedAt: number;
}

/** The resource's Alchemy type tag, and the key its provider is registered under. */
export const AUTH_SCHEMA_TYPE = "effect-auth::PostgresAuthSchema";

/** The `AuthSchema` resource shape, as Alchemy models resources. */
export type AuthSchema = Resource<typeof AUTH_SCHEMA_TYPE, AuthSchemaProps, AuthSchemaAttributes>;

/** The declared {@link AuthSchema} resource. Yield it in an Alchemy program. */
export const AuthSchema = Resource<AuthSchema>(AUTH_SCHEMA_TYPE);

/**
 * An {@link AuthSchema} names a database its provider does not hold a database
 * for. Raised instead of skipping the work: a silently-skipped `reconcile`
 * would leave the schema unapplied, and a silently-skipped `delete` would
 * break the {@link AuthSchemaProps.dropOnDelete} contract.
 */
export class UnknownDatabaseError extends Schema.TaggedError<
  UnknownDatabaseError,
  { readonly brand: unique symbol }
>()("UnknownDatabaseError", {
  message: Schema.String,
  /** The database name the resource asked for. */
  database: Schema.String,
  /** The names the provider was built with. */
  registered: Schema.Array(Schema.String),
}) {}

/**
 * A Postgres database an {@link AuthSchemaProvider} reconciles: the
 * `SqlClient` layer each lifecycle operation connects with. Build one with
 * `database(url)` from this package, or with {@link postgresDatabase} over any
 * Postgres `SqlClient` layer.
 */
export interface PostgresDatabase {
  readonly _tag: "PostgresDatabase";
  readonly client: Layer.Layer<SqlClient.SqlClient, SqlError.SqlError>;
}

/**
 * A Postgres database for {@link AuthSchemaProvider}, over any layer that
 * provides a Postgres `SqlClient`. The layer is built once per lifecycle
 * operation, so it should connect rather than hold a connection.
 */
export const postgresDatabase = (
  client: Layer.Layer<SqlClient.SqlClient, SqlError.SqlError>,
): PostgresDatabase => ({ _tag: "PostgresDatabase", client });

/** A database {@link AuthSchemaProvider} can reconcile. */
export type AuthSchemaDatabase = PostgresDatabase;

const clientOf = (database: AuthSchemaDatabase) => database.client;

/**
 * The auth tables that currently exist, sorted. `_` is escaped so the `LIKE`
 * pattern matches a literal underscore and never the application's own tables.
 * Postgres reads the current schema only, the one the DDL created them in.
 */
const listAuthTables = (
  database: AuthSchemaDatabase,
): Effect.Effect<readonly string[], SqlError.SqlError> =>
  Effect.gen(function* () {
    const sql = yield* SqlClient.SqlClient;
    const rows = yield* sql<{ readonly name: string }>`
      SELECT table_name AS name FROM information_schema.tables
      WHERE table_schema = current_schema() AND table_name LIKE ${"auth\\_%"} ESCAPE '\\'
      ORDER BY table_name`;

    return rows.map((row) => row.name);
  }).pipe(Effect.provide(clientOf(database)));

/**
 * Drop every auth table and the migrator's record of it (`Preset.drop`).
 * Idempotent.
 */
const dropAuthTables = (
  database: AuthSchemaDatabase,
): Effect.Effect<void, Auth.Errors.AuthError | SqlError.SqlError> =>
  Preset.drop.pipe(Effect.provide(clientOf(database)));

/** Bring the database onto the preset (`Preset.migrate`). Safe on every deploy. */
const migrate = (database: AuthSchemaDatabase) =>
  Preset.migrate(Migrator).pipe(Effect.provide(clientOf(database)));

const migrations = (
  database: AuthSchemaDatabase,
): Effect.Effect<number, Auth.Errors.AuthError | SqlError.SqlError> =>
  Migrator.history(Preset.database).pipe(
    Effect.map((entries) => entries.length),
    Effect.mapError((cause) =>
      SqlError.isSqlError(cause)
        ? cause
        : new Auth.Errors.AuthError({ message: "effect-orm migration history unreadable", cause }),
    ),
    Effect.provide(clientOf(database)),
  );

const observe = (
  database: AuthSchemaDatabase,
  appliedAt: number,
): Effect.Effect<AuthSchemaAttributes, Auth.Errors.AuthError | SqlError.SqlError> =>
  Effect.all(
    { tables: listAuthTables(database), migrations: migrations(database) },
    { concurrency: 1 },
  ).pipe(Effect.map(({ tables, migrations: count }) => ({ tables, migrations: count, appliedAt })));

/**
 * The databases an {@link AuthSchemaProvider} drives: {@link PostgresDatabase}s.
 *
 * Either one database for the whole stack, or several keyed by the name each
 * resource selects with {@link AuthSchemaProps.database}.
 */
export type AuthSchemaProviderOptions =
  | {
      /** The database every {@link AuthSchema} with no `database` prop uses. */
      readonly database: AuthSchemaDatabase;
    }
  | {
      /** Databases by name, selected per resource with `database`. */
      readonly databases: Readonly<Record<string, AuthSchemaDatabase>>;
    };

// alchemy types the lifecycle props as required, but they arrive `undefined`
// on a first deploy (no `olds` yet), so widen before defaulting.
const propsOrEmpty = (props?: AuthSchemaProps): AuthSchemaProps => props ?? {};

/**
 * The provider that drives the {@link AuthSchema} lifecycle, as a `Layer`.
 * Provide it to your stack alongside the other providers, with the Postgres
 * database(s) it should reconcile. A database is reached by URL, since a
 * Hyperdrive binding only exists inside a Worker:
 *
 * ```ts
 * import * as AuthPostgres from "@thomasfosterau/effect-auth-alchemy-postgres";
 *
 * Alchemy.Stack("app", {
 *   providers: Layer.mergeAll(
 *     Cloudflare.providers(),
 *     AuthPostgres.AuthSchema.AuthSchemaProvider({
 *       database: AuthPostgres.Postgres.database(Redacted.make(process.env.DATABASE_URL)),
 *     }),
 *   ),
 *   state: Cloudflare.state(),
 * }, program);
 * ```
 *
 * Several databases in one stack are registered by name, and each resource
 * picks one:
 *
 * ```ts
 * AuthSchemaProvider({ databases: { primary: primaryDb, tenants: tenantDb } });
 * yield* AuthSchema("tenant-auth", { database: "tenants" });
 * ```
 *
 * The databases are held by the provider closure, so every lifecycle
 * operation — including the `delete` a real `alchemy destroy` replays from
 * persisted state — can connect. They cannot travel in props, which persist
 * as plain data.
 */
export const AuthSchemaProvider = (options: AuthSchemaProviderOptions) => {
  const databases: Readonly<Record<string, AuthSchemaDatabase>> =
    "database" in options ? { [DEFAULT_DATABASE]: options.database } : options.databases;

  const resolve = (
    id: string,
    props: AuthSchemaProps,
  ): Effect.Effect<AuthSchemaDatabase, UnknownDatabaseError> =>
    Effect.suspend(() => {
      const name = props.database ?? DEFAULT_DATABASE;
      const database = databases[name];
      if (database !== undefined) return Effect.succeed(database);
      const registered = Record.keys(databases);
      return Effect.fail(
        new UnknownDatabaseError({
          message:
            `AuthSchema '${id}' targets database '${name}', which AuthSchemaProvider ` +
            `was not given. Registered: ${Array.match(registered, { onEmpty: () => "(none)", onNonEmpty: (names) => names.join(", ") })}. ` +
            "Pass the database to AuthSchemaProvider — it must stay registered for " +
            "destroys too, which run from persisted state.",
          database: name,
          registered,
        }),
      );
    });

  return Provider.succeed(AuthSchema, {
    read: ({ id, olds, output }) =>
      resolve(id, propsOrEmpty(olds)).pipe(
        Effect.flatMap((database) => observe(database, output?.appliedAt ?? 0)),
        Effect.map((observed) =>
          Array.isReadonlyArrayNonEmpty(observed.tables) ? observed : undefined,
        ),
      ),

    // Changes are always applied in place by re-running the migrator, which
    // refuses destructive changes. The bound database is never a
    // replacement trigger, so a diff can never destroy auth data.
    diff: () => Effect.succeed({ action: "update" as const }),

    reconcile: ({ id, news }) =>
      Effect.gen(function* () {
        const database = yield* resolve(id, propsOrEmpty(news));
        yield* migrate(database);
        const appliedAt = yield* Clock.currentTimeMillis;
        return yield* observe(database, appliedAt);
      }),

    // `olds` here is the resource's *persisted* props, replayed by the engine
    // during a destroy — plain data only. The database comes from the closure,
    // so the drop works on a real `alchemy destroy` and not just in-process.
    delete: ({ id, olds }) => {
      const props = propsOrEmpty(olds);
      return props.dropOnDelete === true
        ? Effect.flatMap(resolve(id, props), dropAuthTables)
        : Effect.void;
    },

    // Non-listable: the schema lives inside a database the caller can
    // already reach. There is no account-wide API that enumerates
    // effect-auth schemas, so `alchemy nuke` sees nothing here.
    list: () => Effect.succeed([]),
  });
};
