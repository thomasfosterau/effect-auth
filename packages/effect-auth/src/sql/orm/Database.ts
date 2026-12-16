/**
 * The effect-orm client the stores run on, resolved per query so an
 * application can hand over a request-scoped one.
 */

import * as Context from "effect/Context";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import type { Client, Database, Table } from "@thomasfosterau/effect-orm";

/**
 * Any effect-orm database: the stores reach their tables through the mapping
 * they were given, not through the database's declared names.
 */
export type AnyDatabase = Database.Database<
  string,
  // oxlint-disable-next-line effect/no-unsafe-dictionary-type -- a database's objects are tables and its indexes, which effect-orm exports no common type for
  Record<string, Table.AnyTable | object>,
  any,
  any
>;

/** A client over any database, which an application's own `Client.make(app)` is. */
export type AnyClient = Client.DatabaseClient<AnyDatabase>;

/** How the stores reach the database. */
export interface OrmHandle {
  /** The client, resolved for each query. */
  readonly client: Effect.Effect<AnyClient>;
  /**
   * Whether reads may go to a read replica. Off by default: a session written
   * by one request must be readable by the next, which a lagging replica may
   * not be yet.
   */
  readonly replicaReads: boolean;
}

/** The effect-orm database the stores of this package run on. */
export class OrmDatabase extends Context.Service<OrmDatabase, OrmHandle>()(
  "@thomasfosterau/effect-auth/sql/OrmDatabase",
) {}

/** Options for {@link layer}. */
export interface LayerOptions {
  /**
   * Send the stores' plain reads to a read replica, when the client has one.
   * A read right after a store's own write always goes to the primary.
   */
  readonly replicaReads?: boolean;
}

/**
 * Provide the client the stores run on: a client, or an effect resolving one
 * per query (a request-scoped client held in a `Context.Reference`, say).
 *
 * @example
 * ```ts
 * import { Effect, Layer } from "effect";
 * import { Client, Database } from "@thomasfosterau/effect-orm";
 * import * as Sql from "@thomasfosterau/effect-auth/sql/pg";
 *
 * const app = Database.make("app", Sql.Tables.tables.group);
 * // A request-scoped client: resolved again for every query.
 * const perRequest = (client: Effect.Effect<Client.DatabaseClient<typeof app>>) =>
 *   Sql.Layers.layer(Sql.Tables.tables).pipe(Layer.provide(Sql.Database.layer(client)));
 * ```
 */
export const layer = (
  client: AnyClient | Effect.Effect<AnyClient>,
  options?: LayerOptions,
): Layer.Layer<OrmDatabase> =>
  Layer.succeed(OrmDatabase, {
    client: Effect.isEffect(client) ? client : Effect.succeed(client),
    replicaReads: options?.replicaReads ?? false,
  });

/**
 * Like {@link layer}, from an effect that builds the client once, such as
 * `Client.make(app)` over the application's `SqlClient`.
 */
export const layerEffect = <E, R>(
  client: Effect.Effect<AnyClient, E, R>,
  options?: LayerOptions,
): Layer.Layer<OrmDatabase, E, R> =>
  Layer.effect(
    OrmDatabase,
    Effect.map(client, (resolved) => ({
      client: Effect.succeed(resolved),
      replicaReads: options?.replicaReads ?? false,
    })),
  );
