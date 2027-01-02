/**
 * The `auth_*` preset as a whole: every store over {@link Portable.tables} in
 * one layer, the migration that brings a database onto them (from the core
 * `./sql`'s tables too), and the sweep of expired rows. The Alchemy packages
 * build on it; it replaces the core's `Sql.layer`, `Sql.migrate` and
 * `Sql.purgeExpired`.
 */

import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as Struct from "effect/Struct";
import * as SqlClient from "effect/sql/SqlClient";
import type * as SqlError from "effect/sql/SqlError";
import * as Auth from "@thomasfosterau/effect-auth";
import type * as Expr from "@thomasfosterau/effect-orm/Expr";
import * as Order from "effect/Order";
import { Client, Migration } from "@thomasfosterau/effect-orm";
import { type AnyTable, getName, isTable } from "@thomasfosterau/effect-orm/Table";
import {
  and,
  Database,
  eq,
  sql,
  isNotNull,
  isNull,
  lt,
  lte,
  or,
  row,
} from "@thomasfosterau/effect-orm";
import * as AccountActivityStore from "./AccountActivityStore.ts";
import * as AccountLockoutStore from "./AccountLockoutStore.ts";
import * as Aggregates from "./Aggregates.ts";
import * as AuditStore from "./AuditStore.ts";
import { type LayerOptions as DatabaseLayerOptions, layerEffect, OrmDatabase } from "./Database.ts";
import * as EmailOtpStore from "./EmailOtpStore.ts";
import * as EmailPasswordStore from "./EmailPasswordStore.ts";
import * as FromSql from "./FromSql.ts";
import * as IdentifierStore from "./IdentifierStore.ts";
import { queryRunner } from "./internal.ts";
import * as MagicLinkStore from "./MagicLinkStore.ts";
import * as MultiFactorStore from "./MultiFactorStore.ts";
import * as OAuthStores from "./OAuthStores.ts";
import * as PendingMultiFactorStore from "./PendingMultiFactorStore.ts";
import * as Portable from "./Portable.ts";
import * as RateLimitStore from "./RateLimitStore.ts";
import * as SessionStore from "./SessionStore.ts";
import * as TokenStore from "./TokenStore.ts";
import * as UserStore from "./UserStore.ts";
import * as WebAuthnStores from "./WebAuthnStores.ts";

/** The preset's database, as the migrators and a client see it. */
export const database = Database.make("auth", Portable.tables.group);

/**
 * `OrmDatabase` over the preset's {@link database}, on the ambient
 * `SqlClient`: what {@link layer} and {@link purgeExpired} run on.
 */
export const clientLayer = (
  options?: DatabaseLayerOptions,
): Layer.Layer<OrmDatabase, Client.UnsupportedDialectError, SqlClient.SqlClient> =>
  layerEffect(Client.make(database), options);

/** Every store {@link layer} provides: the core `Sql.layer`'s set. */
export type Stores =
  | Auth.SessionStore.SessionStore
  | Auth.UserStore.UserStore
  | Auth.User.UserServiceStore
  | Auth.Email.EmailPasswordStore
  | Auth.Password.PasswordResetUserStore
  | Auth.RateLimit.RateLimitStore
  | Auth.Email.EmailVerificationStore
  | Auth.MultiFactor.ChallengeStore
  | Auth.MultiFactor.CredentialStore
  | Auth.OAuth.OAuthStateStore
  | Auth.OAuth.OAuthAccountStore
  | Auth.OAuth.OAuthUserStore
  | Auth.Password.PasswordResetStore
  | Auth.MagicLink.MagicLinkStore
  | Auth.MagicLink.MagicLinkUserStore
  | Auth.Email.EmailOtpStore
  | Auth.Email.EmailOtpUserStore
  | Auth.MultiFactor.MultiFactorStore
  | Auth.MultiFactor.PendingMultiFactorStore
  | Auth.Identifier.IdentifierStore
  | Auth.Plugins.AccountLockoutStore
  | Auth.ApiKey.ApiKeyStore
  | Auth.Admin.AdminUserStore
  | Auth.Organization.OrganizationStores
  | Auth.AccountActivityStore.AccountActivityStore
  | Auth.AuditLog.AuditStore;

/** Options for {@link layer}. */
export interface LayerOptions extends Aggregates.LayerOptions {
  /**
   * Offer the `SessionStore` without `createWithinLimit`, for a database whose
   * transactions are not atomic across reads (D1). A per-user session cap is
   * then refused when the session service is built.
   */
  readonly withoutSessionCap?: boolean;
}

/**
 * Every store over `tables` (the preset's `auth_*` tables by default, or
 * `Portable.defineTables(...)` under other names), as the core `Sql.layer`
 * provides them. `OrganizationDomainStore`, `DualAuthorizationStore`,
 * `DeviceAuthorizationStore` and the Shared Signals stores
 * (`SharedSignalsStores`) stay outside it, since an application opts into
 * each; add their layers beside it. Users, API keys and organizations are
 * written through their `Auth.Domain` aggregates ({@link "./Aggregates.ts"}).
 */
export const layer = (
  tables: Portable.Tables = Portable.tables,
  options?: LayerOptions,
): Layer.Layer<Stores, never, OrmDatabase> => {
  const users = { users: tables };
  const sessions =
    options?.withoutSessionCap === true
      ? Layer.effect(
          Auth.SessionStore.SessionStore,
          Effect.map(SessionStore.make(tables), Struct.omit(["createWithinLimit"])),
        )
      : SessionStore.layer(tables);
  return Layer.mergeAll(
    sessions,
    UserStore.layer(tables),
    Aggregates.layer(tables, options),
    EmailPasswordStore.passwordResetUserLayer(tables),
    RateLimitStore.layer(tables),
    TokenStore.layer(tables),
    WebAuthnStores.challengeLayer(tables),
    WebAuthnStores.credentialLayer(tables),
    OAuthStores.oauthStateLayer(tables),
    OAuthStores.oauthAccountLayer({ oauthAccounts: tables.oauthAccounts, ...users }),
    MagicLinkStore.layer(tables),
    EmailOtpStore.layer(tables),
    MultiFactorStore.layer(tables),
    PendingMultiFactorStore.layer(tables),
    IdentifierStore.layer(tables),
    AccountLockoutStore.layer(tables),
    AccountActivityStore.layer({ accountActivity: tables.accountActivity, ...users }),
    AuditStore.layer(tables),
  );
};

/** What {@link migrate} needs of a dialect's `Migrator` (`effect-orm-pg` or `effect-orm-sqlite`). */
export interface Migrator<E> {
  readonly apply: (db: typeof database) => Effect.Effect<unknown, E, SqlClient.SqlClient>;
  readonly baseline: (db: typeof database) => Effect.Effect<unknown, E, SqlClient.SqlClient>;
  readonly history: (
    db: typeof database,
  ) => Effect.Effect<ReadonlyArray<unknown>, E, SqlClient.SqlClient>;
}

/**
 * Bring the database behind the ambient `SqlClient` onto the preset with the
 * dialect's migrator. A database the migrator has never recorded is first
 * moved off the core `Sql.migrate`'s tables, when it has them
 * (`FromSql.migrate`), and the result recorded as its baseline; then
 * `apply` makes any later change. Safe on every deploy.
 *
 * @example
 * ```ts
 * import * as Migrator from "@thomasfosterau/effect-orm-pg/Migrator";
 *
 * yield* Preset.migrate(Migrator); // with a PostgreSQL SqlClient provided
 * ```
 */
export const migrate = <E>(
  migrator: Migrator<E>,
): Effect.Effect<void, Auth.Errors.AuthError, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const recorded = yield* migrator.history(database);
    if (Array.isReadonlyArrayEmpty(recorded)) {
      yield* FromSql.migrate;
      // FromSql leaves a database without the old tables as it is, so the
      // preset's tables are here before `apply` only when it moved them, or
      // when migration files (`FromSql.statements`) did.
      if (yield* hasPresetTables) {
        yield* addVersionColumns();
        // The baseline records every declared table as present, so one an
        // earlier release's `FromSql.statements` did not make is made here.
        const client = yield* SqlClient.SqlClient;
        yield* Effect.forEach(FromSql.sharedSignals, (statement) => client.unsafe(statement), {
          concurrency: 1,
          discard: true,
        });
        yield* migrator.baseline(database);
      }
    }
    yield* migrator.apply(database);
  }).pipe(
    Effect.mapError((cause) =>
      cause instanceof Auth.Errors.AuthError
        ? cause
        : new Auth.Errors.AuthError({ message: "effect-auth-orm migration failed", cause }),
    ),
  );

/**
 * Every store over the preset's tables, on the ambient `SqlClient`, once
 * {@link migrate} has brought the database onto them: {@link layer},
 * {@link clientLayer} and {@link migrate} in one. To migrate in a deploy step
 * instead, and to use other table names, compose those three.
 *
 * @example
 * ```ts
 * import * as Migrator from "@thomasfosterau/effect-orm-sqlite/Migrator";
 *
 * const stores = Preset.layerMigrated(Migrator); // needs a SQLite SqlClient
 * ```
 */
export const layerMigrated = <E>(
  migrator: Migrator<E>,
  options?: LayerOptions,
): Layer.Layer<
  Stores,
  Auth.Errors.AuthError | Client.UnsupportedDialectError,
  SqlClient.SqlClient
> =>
  layer(Portable.tables, options).pipe(
    Layer.provide(clientLayer()),
    Layer.provide(Layer.effectDiscard(migrate(migrator))),
  );

const hasTable = (name: string): Effect.Effect<boolean, SqlError.SqlError, SqlClient.SqlClient> =>
  Effect.gen(function* () {
    const client = yield* SqlClient.SqlClient;
    const rows = yield* client.onDialectOrElse({
      pg: () =>
        client<{ readonly found: unknown }>`SELECT to_regclass(${name}) IS NOT NULL AS found`,
      orElse: () =>
        client<{
          readonly found: unknown;
        }>`SELECT COUNT(*) > 0 AS found FROM sqlite_master WHERE type = 'table' AND name = ${name}`,
    });

    return Option.exists(Array.head(rows), (first) => Boolean(first.found));
  });

const hasPresetTables = hasTable(Portable.defaultPortableTableNames.tokens);

/**
 * Files written before the aggregates left the tables without their version
 * columns, which a baseline would then record as there.
 */
const addVersionColumns = Effect.fn("Preset.addVersionColumns")(function* () {
  const client = yield* SqlClient.SqlClient;
  const users = Portable.defaultPortableTableNames.users;
  const found = yield* client.onDialectOrElse({
    pg: () =>
      client`SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(${users}) AND attname = 'version' AND NOT attisdropped`,
    orElse: () => client`SELECT 1 FROM pragma_table_info(${users}) WHERE name = 'version'`,
  });
  if (Array.isReadonlyArrayNonEmpty(found)) return;
  yield* Effect.forEach(FromSql.versionStatements, (statement) => client.unsafe(statement), {
    concurrency: 1,
    discard: true,
  }).pipe(client.withTransaction);
});

/** The preset's tables, by SQL name, sorted. */
export const tableNames: ReadonlyArray<string> = Array.sort(
  Array.map(Array.filter(Record.values(database.objects), isTable), (table): string =>
    getName(table),
  ),
  Order.String,
);

/**
 * Drop the preset's tables (their rows with them) and forget the migrator's
 * record of the database, so a later {@link migrate} starts afresh. The
 * application's own tables, and other databases' records, are left alone.
 */
export const drop: Effect.Effect<void, Auth.Errors.AuthError, SqlClient.SqlClient> = Effect.gen(
  function* () {
    const client = yield* SqlClient.SqlClient;
    yield* Effect.forEach(tableNames, (name) => client`DROP TABLE IF EXISTS ${client(name)}`, {
      concurrency: 1,
      discard: true,
    });
    yield* Effect.forEach(
      [Migration.stateTable, Migration.stepsTable],
      (state) =>
        Effect.when(
          client`DELETE FROM ${client(state)} WHERE ${client("database")} = ${database.name}`,
          hasTable(state),
        ),
      { concurrency: 1, discard: true },
    );
  },
).pipe(
  Effect.mapError(
    (cause) => new Auth.Errors.AuthError({ message: "effect-auth-orm drop failed", cause }),
  ),
);

/** Options for {@link purgeExpired}. */
export interface PurgeExpiredOptions {
  /**
   * The most rows the run deletes from each table. A positive integer;
   * omitted, every expired row goes.
   */
  readonly limit?: number;
  /**
   * How long an email-OTP failure budget outlives its latest wrong code.
   * Default 25 hours.
   */
  readonly otpFailureRetention?: Duration.Input;
  /**
   * How long an unlocked account-lockout counter outlives its key's latest
   * attempt. Default a day. Keep it at least the plugin's `lockoutDurationMs`.
   */
  readonly accountLockoutRetention?: Duration.Input;
}

/** How many rows {@link purgeExpired} deleted, by table. */
export interface PurgeExpiredResult {
  readonly sessions: number;
  readonly oauthStates: number;
  readonly webauthnChallenges: number;
  readonly pendingMultiFactor: number;
  /** Email-verification rows of the tokens table. */
  readonly emailVerifications: number;
  /** Password-reset rows of the tokens table. */
  readonly passwordResets: number;
  readonly magicLinks: number;
  readonly emailOtps: number;
  readonly emailOtpFailures: number;
  readonly rateLimits: number;
  readonly accountLockouts: number;
  /** Records of Shared Signals events past the age their `jti` is checked at. */
  readonly ssfReceivedSets: number;
}

/** {@link PurgeExpiredOptions.otpFailureRetention}'s default. */
export const DEFAULT_OTP_FAILURE_RETENTION: Duration.Duration = Duration.hours(25);
/** {@link PurgeExpiredOptions.accountLockoutRetention}'s default. */
export const DEFAULT_ACCOUNT_LOCKOUT_RETENTION: Duration.Duration = Duration.days(1);

type AnyExpr = Expr.Expr<unknown, string>;

const invalid = (message: string) => new Auth.Errors.AuthError({ message });

const retention = (name: string, input: Duration.Input | undefined, fallback: Duration.Duration) =>
  Effect.gen(function* () {
    if (input === undefined) return fallback;
    const decoded = Option.filter(Duration.fromInput(input), Duration.isFinite);
    return yield* Effect.fromOption(decoded, () =>
      invalid(`purgeExpired ${name} must be a finite duration`),
    );
  });

/**
 * Delete every expired row of the preset's tables, as the core
 * `Sql.purgeExpired` does over its own: sessions, OAuth states, WebAuthn
 * challenges, pending second factors, email-verification and password-reset
 * tokens, magic links, email OTPs and records of received Shared Signals
 * events once `expires_at` is before now; rate
 * limits once their window and block have both passed; email-OTP failure
 * budgets once their latest failure is `otpFailureRetention` old; and
 * account-lockout counters once their lock has ended, or, never locked, once
 * their latest attempt is `accountLockoutRetention` old (a counter without
 * one is stamped now first). Nothing else deletes these rows, so schedule
 * it. With `limit`, each table's `DELETE` takes at most that many rows and
 * rechecks expiry, so a row refreshed meanwhile survives.
 */
export const purgeExpired = (
  tables: Portable.Tables = Portable.tables,
  options?: PurgeExpiredOptions,
): Effect.Effect<PurgeExpiredResult, Auth.Errors.AuthError, OrmDatabase> =>
  Effect.gen(function* () {
    const limit = options?.limit;
    if (limit !== undefined && !(Number.isSafeInteger(limit) && limit > 0)) {
      return yield* invalid(`purgeExpired limit must be a positive integer, got ${String(limit)}`);
    }
    const otpRetention = yield* retention(
      "otpFailureRetention",
      options?.otpFailureRetention,
      DEFAULT_OTP_FAILURE_RETENTION,
    );
    const lockoutRetention = yield* retention(
      "accountLockoutRetention",
      options?.accountLockoutRetention,
      DEFAULT_ACCOUNT_LOCKOUT_RETENTION,
    );
    const query = queryRunner(yield* OrmDatabase);
    const now = yield* DateTime.now;
    const nowMillis = DateTime.toEpochMillis(now);
    const sweep = (
      label: string,
      table: AnyTable,
      keys: readonly [AnyExpr, ...Array<AnyExpr>],
      expired: Expr.Predicate<string>,
    ): Effect.Effect<number, Auth.Errors.AuthError> =>
      query(`purgeExpired.${label}`, (db) => {
        const [first, ...rest] = keys;
        const key = Array.isArrayNonEmpty(rest) ? row(first, ...rest) : first;
        const picked = (count: number) =>
          db
            .select(
              Record.fromEntries(keys.map((anyExpr, index) => [`k${index}`, anyExpr] as const)),
            )
            .from(table)
            .where(expired)
            .limit(count);
        return db
          .deleteFrom(table)
          .where(
            limit === undefined
              ? expired
              : and(expired, sql`${key} IN ${picked(limit)}`.as(Schema.Boolean)),
          )
          .returning({ key: first });
      }).pipe(Effect.map((rows) => rows.length));
    const currentTables = tables;
    const expiredAt = (column: Expr.Expr<DateTime.Utc, string>) => lt(column, now);
    const tokens = (purpose: string) =>
      sweep(
        purpose,
        currentTables.tokens,
        [currentTables.tokens.token],
        and(eq(currentTables.tokens.purpose, purpose), expiredAt(currentTables.tokens.expiresAt)),
      );
    const sessions = yield* sweep(
      "sessions",
      currentTables.sessions,
      [currentTables.sessions.id],
      expiredAt(currentTables.sessions.expiresAt),
    );
    const oauthStates = yield* sweep(
      "oauthStates",
      currentTables.oauthStates,
      [currentTables.oauthStates.state],
      expiredAt(currentTables.oauthStates.expiresAt),
    );
    const webauthnChallenges = yield* sweep(
      "webauthnChallenges",
      currentTables.webauthnChallenges,
      [currentTables.webauthnChallenges.challenge],
      expiredAt(currentTables.webauthnChallenges.expiresAt),
    );
    const pendingMultiFactor = yield* sweep(
      "pendingMultiFactor",
      currentTables.pendingMultiFactor,
      [currentTables.pendingMultiFactor.token],
      expiredAt(currentTables.pendingMultiFactor.expiresAt),
    );
    const emailVerifications = yield* tokens("email-verification");
    const passwordResets = yield* tokens("password-reset");
    const magicLinks = yield* sweep(
      "magicLinks",
      currentTables.magicLinks,
      [currentTables.magicLinks.token],
      expiredAt(currentTables.magicLinks.expiresAt),
    );
    const emailOtps = yield* sweep(
      "emailOtps",
      currentTables.emailOtps,
      [currentTables.emailOtps.email, currentTables.emailOtps.purpose],
      expiredAt(currentTables.emailOtps.expiresAt),
    );
    const emailOtpFailures = yield* sweep(
      "emailOtpFailures",
      currentTables.emailOtpFailures,
      [currentTables.emailOtpFailures.email, currentTables.emailOtpFailures.purpose],
      lt(
        currentTables.emailOtpFailures.lastFailureAt,
        DateTime.subtractDuration(now, otpRetention),
      ),
    );
    const rateLimits = yield* sweep(
      "rateLimits",
      currentTables.rateLimits,
      [currentTables.rateLimits.key],
      and(
        lte(currentTables.rateLimits.resetAt, now),
        or(
          isNull(currentTables.rateLimits.blockedUntil),
          lte(currentTables.rateLimits.blockedUntil, now),
        ),
      ),
    );
    const lockouts = currentTables.accountLockouts;
    yield* query("purgeExpired.accountLockouts.stamp", (db) =>
      db.update(lockouts).set({ lastAttemptAt: nowMillis }).where(isNull(lockouts.lastAttemptAt)),
    );
    const accountLockouts = yield* sweep(
      "accountLockouts",
      lockouts,
      [lockouts.key],
      or(
        and(isNotNull(lockouts.lockedUntil), lte(lockouts.lockedUntil, nowMillis)),
        and(
          isNull(lockouts.lockedUntil),
          lt(lockouts.lastAttemptAt, nowMillis - Duration.toMillis(lockoutRetention)),
        ),
      ),
    );
    const ssfReceivedSets = yield* sweep(
      "ssfReceivedSets",
      currentTables.ssfReceivedSets,
      [currentTables.ssfReceivedSets.issuer, currentTables.ssfReceivedSets.jti],
      expiredAt(currentTables.ssfReceivedSets.expiresAt),
    );

    return {
      sessions,
      oauthStates,
      webauthnChallenges,
      pendingMultiFactor,
      emailVerifications,
      passwordResets,
      magicLinks,
      emailOtps,
      emailOtpFailures,
      rateLimits,
      accountLockouts,
      ssfReceivedSets,
    };
  });
