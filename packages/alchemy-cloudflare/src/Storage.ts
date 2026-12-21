/**
 * Wiring: the bound D1 client, through {@link D1Client.layer}, to a `SqlClient`
 * and every store of effect-auth-orm's `auth_*` preset. There are no
 * D1-specific stores, but the `SessionStore` is offered without
 * `createWithinLimit`.
 */

import type { QueryDatabaseClient } from "@alchemy.run/cloudflare/D1/QueryDatabase";
import type { RuntimeContext } from "alchemy/RuntimeContext";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import type * as Auth from "@thomasfosterau/effect-auth";
import * as Preset from "@thomasfosterau/effect-auth-orm/Preset";
import type { UnsupportedDialectError } from "@thomasfosterau/effect-orm/Client";
import * as Migrator from "@thomasfosterau/effect-orm-sqlite/Migrator";
import * as D1Client from "./D1Client.ts";

/** Every effect-auth store the `auth_*` preset implements. */
export type AuthStores = Preset.Stores;

/**
 * Every effect-auth store, backed by the D1 database that
 * `Cloudflare.D1.QueryDatabase(database)` binds.
 *
 * Provide it once and the auth stack (SessionService, EmailPasswordService,
 * OAuth, WebAuthn, MagicLink, EmailOTP, MultiFactor, ...) has persistence. It
 * needs the `RuntimeContext` of the Worker or Durable Object event it is built
 * in, which Alchemy provides to every handler.
 *
 * The `SessionStore` has no `createWithinLimit`: a D1 batch is atomic only
 * between reads, so it cannot decide and write a per-user session cap in one
 * step. `SessionConfig.maxSessionsPerUser` is therefore refused at build
 * (`SessionConfigError`) over this layer.
 *
 * @example
 * ```ts
 * import * as AuthD1 from "@thomasfosterau/effect-auth-alchemy-cloudflare";
 *
 * const db = yield* Cloudflare.D1.QueryDatabase(AuthDatabase);
 * // in a handler:
 * yield* handle(request).pipe(Effect.provide(AuthD1.Storage.layer(db)));
 * ```
 */
export const layer = (
  database: QueryDatabaseClient,
): Layer.Layer<AuthStores, UnsupportedDialectError, RuntimeContext> =>
  Preset.layer(undefined, { withoutSessionCap: true }).pipe(
    Layer.provide(Preset.clientLayer()),
    Layer.provide(D1Client.layer({ db: database })),
  );

/**
 * Bring a D1 database onto effect-auth-orm's `auth_*` preset with effect-orm's
 * SQLite migrator (`Preset.migrate`), moving the tables an earlier
 * `Sql.migrate` created on the first run. Safe on each deploy or cold start.
 * Inside an Alchemy program, declare the {@link "./AuthSchema.ts" | AuthSchema}
 * action instead and let the engine run it on deploy.
 */
export const migrate = (
  database: QueryDatabaseClient,
): Effect.Effect<void, Auth.Errors.AuthError, RuntimeContext> =>
  Preset.migrate(Migrator).pipe(Effect.provide(D1Client.layer({ db: database })));

/**
 * Delete every expired row from a D1 database (`Preset.purgeExpired`, which
 * lists the tables).
 *
 * Nothing else deletes them, so schedule this from the Worker (a cron
 * trigger's `scheduled` handler) to keep those tables bounded.
 */
export const purgeExpired = (
  database: QueryDatabaseClient,
  options?: Preset.PurgeExpiredOptions,
): Effect.Effect<
  Preset.PurgeExpiredResult,
  Auth.Errors.AuthError | UnsupportedDialectError,
  RuntimeContext
> =>
  Preset.purgeExpired(undefined, options).pipe(
    Effect.provide(Preset.clientLayer().pipe(Layer.provide(D1Client.layer({ db: database })))),
  );
