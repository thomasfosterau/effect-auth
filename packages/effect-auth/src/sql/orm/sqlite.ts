/**
 * `@thomasfosterau/effect-auth/sql/sqlite`: the core's stores on effect-orm, with
 * their `effect_auth_*` tables for SQLite (`Tables`). Each store is a
 * namespace with `make` and `layer`, taking the tables or a
 * `Columns.defineSchema` mapping onto the application's own; `Database.layer`
 * provides the effect-orm client they run on. Needs `@thomasfosterau/effect-orm`
 * and `@thomasfosterau/effect-orm-sqlite`.
 *
 * @example
 * ```ts
 * import { Layer } from "effect";
 * import { Client, Database } from "@thomasfosterau/effect-orm";
 * import * as Sql from "@thomasfosterau/effect-auth/sql/sqlite";
 *
 * const app = Database.make("app", Sql.Tables.tables.group);
 * const stores = Sql.Layers.layer(Sql.Tables.tables).pipe(
 *   Layer.provide(Sql.Database.layerEffect(Client.make(app))),
 * );
 * ```
 *
 * @since 0.15.0
 */

/** @since 0.15.0 */
export * as Tables from "./SqliteTables.ts";
/** @since 0.15.0 */
export * as ApiKeyStore from "./ApiKeyStore.ts";
/** @since 0.15.0 */
export * as Columns from "./Columns.ts";
/** @since 0.15.0 */
export * as Database from "./Database.ts";
/** @since 0.15.0 */
export * as DeviceAuthorizationStore from "./DeviceAuthorizationStore.ts";
/** @since 0.15.0 */
export * as EmailPasswordStore from "./EmailPasswordStore.ts";
/** @since 0.15.0 */
export * as IdentifierStore from "./IdentifierStore.ts";
/** @since 0.15.0 */
export * as Layers from "./Layers.ts";
/** @since 0.15.0 */
export * as RateLimitStore from "./RateLimitStore.ts";
/** @since 0.15.0 */
export * as SessionStore from "./SessionStore.ts";
/** @since 0.15.0 */
export * as SingleTableIdentifierStore from "./SingleTableIdentifierStore.ts";
/** @since 0.15.0 */
export * as TableNames from "./TableNames.ts";
/** @since 0.15.0 */
export * as TokenStore from "./TokenStore.ts";
/** @since 0.15.0 */
export * as UserServiceStore from "./UserServiceStore.ts";
/** @since 0.15.0 */
export * as UserStore from "./UserStore.ts";
