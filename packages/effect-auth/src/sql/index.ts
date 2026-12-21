/**
 * `@thomasfosterau/effect-auth/sql`: storage layers over `effect/sql`'s
 * `SqlClient` for SQLite, D1 and PostgreSQL, adding no dependency. MySQL is not
 * supported. The root barrel does not re-export it.
 *
 * **Deprecated**, and removed in a later 0.x minor. effect-auth-orm's `auth_*`
 * preset (`@thomasfosterau/effect-auth-orm/Preset`) replaces it: the same
 * stores over effect-orm, for SQLite, D1 and PostgreSQL. Its `migrate`, given
 * a dialect's effect-orm migrator, moves a database this module's `migrate`
 * created onto its tables (rows kept) on the first run, then records each
 * migration. `readScopeWhere` is not deprecated.
 *
 * @example
 * ```ts skip-type-checking
 * import { Effect, Layer } from "effect";
 * import * as Sql from "@thomasfosterau/effect-auth/sql";
 *
 * // SqlClientLayer: any Layer providing SqlClient.SqlClient
 * const stores = Sql.layer.pipe(Layer.provide(SqlClientLayer));
 * const setup = Sql.migrate.pipe(Effect.provide(SqlClientLayer));
 * ```
 */

export * from "./Schema.ts";
export * from "./Stores.ts";
export * from "./ReadScope.ts";
