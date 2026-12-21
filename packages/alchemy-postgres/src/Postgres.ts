/**
 * Postgres for effect-auth on Alchemy: a `SqlClient` over a Hyperdrive binding
 * or any Postgres URL, effect-auth-orm's `auth_*` preset stores over it
 * ({@link layer}), and the {@link database} target `AuthSchemaProvider`
 * reconciles on deploy. On Workers, `@effect/sql-pg` needs `nodejs_compat`.
 *
 * @example At runtime, over Hyperdrive
 * ```ts skip-type-checking
 * import * as Postgres from "@thomasfosterau/effect-auth-alchemy-postgres";
 *
 * const AppLayer = Auth.layer.pipe(Layer.provide(Postgres.Postgres.layer(env.HYPERDRIVE)));
 * ```
 *
 * @example On deploy, by URL
 * ```ts skip-type-checking
 * AuthSchemaProvider({ database: Postgres.Postgres.database(Redacted.make(process.env.DATABASE_URL)) });
 * ```
 *
 * @module effect-auth-alchemy-postgres
 */

import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Redacted from "effect/Redacted";
import type { SqlClient, SqlError } from "effect/sql";
import * as PgClient from "@effect/sql-pg/PgClient";
import type * as Auth from "@thomasfosterau/effect-auth";
import type { OrmDatabase } from "@thomasfosterau/effect-auth-orm/Database";
import * as Preset from "@thomasfosterau/effect-auth-orm/Preset";
import type { UnsupportedDialectError } from "@thomasfosterau/effect-orm/Client";
import * as Migrator from "@thomasfosterau/effect-orm-pg/Migrator";
import { postgresDatabase, type PostgresDatabase } from "./AuthSchema.ts";

/** Every effect-auth store the `auth_*` preset implements. */
export type AuthStores = Preset.Stores;

/**
 * A Cloudflare Hyperdrive binding, typed structurally. effect-auth reads only
 * its connection string. `@cloudflare/workers-types`' `Hyperdrive` satisfies
 * this type, so no Cloudflare types package is a dependency.
 */
export interface Hyperdrive {
  readonly connectionString: string;
}

/** Where to connect: a Hyperdrive binding, or a Postgres URL. */
export type Source = Hyperdrive | Redacted.Redacted;

/** `@effect/sql-pg` pool settings. The connection itself comes from the {@link Source}. */
export type ClientOptions = Omit<PgClient.PgPoolConfig, "url">;

const urlOf = (source: Source): Redacted.Redacted =>
  Redacted.isRedacted(source) ? source : Redacted.make(source.connectionString);

/**
 * The `SqlClient` for a Hyperdrive binding or a Postgres URL, as a layer.
 * The options are `@effect/sql-pg`'s pool settings.
 */
export const clientLayer = (
  source: Source,
  options: ClientOptions = {},
): Layer.Layer<SqlClient.SqlClient, SqlError.SqlError> =>
  PgClient.layer({ ...options, url: urlOf(source) });

const ormLayer = (
  source: Source,
  options?: ClientOptions,
): Layer.Layer<OrmDatabase, SqlError.SqlError | UnsupportedDialectError> =>
  Preset.clientLayer().pipe(Layer.provide(clientLayer(source, options)));

/**
 * Every effect-auth store, backed by Postgres through a Hyperdrive binding
 * (or a URL), over effect-auth-orm's `auth_*` tables.
 */
export const layer = (
  source: Source,
  options?: ClientOptions,
): Layer.Layer<AuthStores, SqlError.SqlError | UnsupportedDialectError> =>
  layerOver(clientLayer(source, options));

/** Every effect-auth store, over any layer that provides a Postgres `SqlClient`. */
export const layerOver = <E>(
  client: Layer.Layer<SqlClient.SqlClient, E>,
): Layer.Layer<AuthStores, E | UnsupportedDialectError> =>
  Preset.layer().pipe(Layer.provide(Preset.clientLayer()), Layer.provide(client));

/**
 * Bring a Postgres database onto effect-auth-orm's `auth_*` preset with
 * effect-orm's migrator (`Preset.migrate`), moving the tables an earlier
 * `Sql.migrate` created on the first run. Inside an Alchemy program, declare
 * `AuthSchema` with a {@link database} target instead.
 */
export const migrate = (
  source: Source,
  options?: ClientOptions,
): Effect.Effect<void, Auth.Errors.AuthError | SqlError.SqlError> =>
  Preset.migrate(Migrator).pipe(Effect.provide(clientLayer(source, options)));

/**
 * Delete every expired row (`Preset.purgeExpired`, which lists the tables).
 * Schedule it from a cron trigger.
 */
export const purgeExpired = (
  source: Source,
  options?: ClientOptions,
  purge?: Preset.PurgeExpiredOptions,
): Effect.Effect<
  Preset.PurgeExpiredResult,
  Auth.Errors.AuthError | SqlError.SqlError | UnsupportedDialectError
> => Preset.purgeExpired(undefined, purge).pipe(Effect.provide(ormLayer(source, options)));

/**
 * A Postgres database for `AuthSchemaProvider` to reconcile, reached by URL.
 * The provider holds the target as it holds a D1 binding, so a destroy, which
 * runs from persisted state, can still reach the database.
 */
export const database = (url: Redacted.Redacted, options?: ClientOptions): PostgresDatabase =>
  postgresDatabase(clientLayer(url, options));
