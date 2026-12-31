/**
 * This package's tables in portable SQL, under the core `./sql`'s `auth_*`
 * names: one declaration for PostgreSQL, SQLite and D1. Instants are
 * epoch-millisecond `BIGINT`s, booleans `INTEGER` 0/1 and structured values
 * JSON `TEXT`, as the core's `./sql` stores them. The stores read and write
 * them as they do `Pg.tables`.
 */

import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Schema from "effect/Schema";
import * as SchemaTransformation from "effect/SchemaTransformation";
import * as Auth from "@thomasfosterau/effect-auth";
import * as Column from "@thomasfosterau/effect-orm/Column";
import * as OrmDatabase from "@thomasfosterau/effect-orm/Database";
import * as Index from "@thomasfosterau/effect-orm/TableIndex";
import * as Table from "@thomasfosterau/effect-orm/Table";
import { type ColumnKit, type IndexNamer, defineCoreTables } from "./CoreTables.ts";
import { type TableNames, defaultTableNames } from "./TableNames.ts";

const SafeInteger = Schema.Int.check(
  Schema.isBetween({ minimum: Number.MIN_SAFE_INTEGER, maximum: Number.MAX_SAFE_INTEGER }),
);

/**
 * An `int8` however the driver returns it (a `number`, a `bigint` or a decimal
 * string), read as a safe integer. A value past the safe range does not
 * decode, rather than round. Encodes as a `number`.
 */
const Int8 = Schema.Union([
  SafeInteger,
  Schema.BigInt.pipe(
    Schema.decodeTo(
      SafeInteger,
      SchemaTransformation.transform({ decode: Number, encode: globalThis.BigInt }),
    ),
  ),
  Schema.String.check(Schema.isPattern(/^-?(?:0|[1-9]\d*)$/)).pipe(
    Schema.decodeTo(
      SafeInteger,
      SchemaTransformation.transform({ decode: Number, encode: String }),
    ),
  ),
]);

/** Epoch milliseconds, read as a `DateTime.Utc`. */
const Instant = Int8.pipe(
  Schema.decodeTo(
    Schema.DateTimeUtcFromMillis,
    SchemaTransformation.passthrough({ strict: false }),
  ),
);

/** `0` or `1`, read as a boolean, in either dialect. */
const IntBoolean = Int8.pipe(
  Schema.decodeTo(Schema.BooleanFromBit, SchemaTransformation.passthrough({ strict: false })),
);

const millis = () => Column.custom("bigint", Int8);
const instant = () => Column.custom("bigint", Instant);
const boolean = () => Column.custom("integer", IntBoolean);
const json = <S extends Column.AnyCodec>(schema: S) =>
  Column.custom("text", Schema.fromJsonString(schema));

/** The optimistic-concurrency token `Aggregates` guards its writes with. */
const version = () => millis().default(0);

const kit: ColumnKit = {
  text: Column.text,
  integer: Column.integer,
  millis,
  timestamp: instant,
  boolean,
  json,
  version,
};

/** The `auth_*` names: the core `./sql`'s, where it has the table. */
export const defaultPortableTableNames: TableNames = Record.map(defaultTableNames, (name) =>
  name.replace(/^effect_auth_/, "auth_"),
);

/**
 * The core `./sql`'s names for the indexes it has, by the name `CoreTables`
 * would give them, so a database it created keeps its indexes.
 */
const sqlIndexSuffixes = {
  expires_at_idx: "expires_idx",
  user_id_idx: "user_idx",
  provider_key: "provider_idx",
  last_failure_at_idx: "last_idx",
  locked_until_idx: "locked_idx",
  slug_key: "slug_idx",
  organization_id_user_id_key: "org_user_idx",
  organization_id_created_at_idx: "org_created_idx",
  organization_id_idx: "org_idx",
  team_id_user_id_key: "team_user_idx",
  organization_id_role_key: "org_role_idx",
  organization_id_domain_key: "org_domain_idx",
  verified_domain_key: "verified_idx",
  domain_created_at_idx: "domain_idx",
  status_expires_at_idx: "pending_idx",
} satisfies Readonly<Record<string, string>>;

const sqlIndexName: IndexNamer = (table, suffix) =>
  `${table}_${Option.getOrElse(Record.get<string, string>(sqlIndexSuffixes, suffix), () => suffix)}`;

const Permissions = Schema.Record(Schema.String, Schema.Array(Schema.String));

/**
 * Declare the tables, renaming any of them. Their column keys are the stores'
 * field names, so they need no `defineSchema` mapping.
 *
 * @example
 * ```ts
 * const app = Database.make("app", Portable.tables.group);
 * const stores = Layers.layer(Portable.tables);
 * ```
 */
export const defineTables = (names?: Partial<TableNames>) => {
  const resolved: TableNames = { ...defaultPortableTableNames, ...names };

  const sessions = Table.make(resolved.sessions, {
    id: Column.text().primaryKey(),
    userId: Column.text().named("user_id"),
    expiresAt: instant().named("expires_at"),
    createdAt: instant().named("created_at"),
    lastActivityAt: instant().named("last_activity_at"),
    attributes: json(Auth.Types.JsonObject).nullable(),
  });

  const users = Table.make(resolved.users, {
    id: Column.text().primaryKey(),
    name: Column.text().nullable(),
    image: Column.text().nullable(),
    passwordHash: Column.text().named("password_hash").nullable(),
    attributes: json(Auth.Types.JsonObject).nullable(),
    createdAt: instant().named("created_at"),
    updatedAt: instant().named("updated_at"),
    version: version(),
  });

  const identifiers = Table.make(resolved.identifiers, {
    id: Column.text().primaryKey(),
    userId: Column.text().named("user_id"),
    type: Column.text(),
    value: Column.text(),
    verified: boolean().default(false),
    verifiedAt: instant().named("verified_at").nullable(),
    createdAt: instant().named("created_at"),
  });

  const apiKeys = Table.make(resolved.apiKeys, {
    id: Column.text().primaryKey(),
    userId: Column.text().named("user_id"),
    name: Column.text().nullable(),
    prefix: Column.text().nullable(),
    start: Column.text(),
    keyHash: Column.text().named("key_hash"),
    enabled: boolean().default(true),
    expiresAt: instant().named("expires_at").nullable(),
    lastUsedAt: instant().named("last_used_at").nullable(),
    permissions: json(Permissions).nullable(),
    metadata: json(Auth.Types.JsonObject).nullable(),
    remaining: Column.integer().nullable(),
    refillAmount: Column.integer().named("refill_amount").nullable(),
    refillInterval: millis().named("refill_interval").nullable(),
    refillMax: Column.integer().named("refill_max").nullable(),
    lastRefillAt: instant().named("last_refill_at").nullable(),
    rateLimitMaxRequests: Column.integer().named("rate_limit_max_requests").nullable(),
    rateLimitWindowMs: millis().named("rate_limit_window_ms").nullable(),
    createdAt: instant().named("created_at"),
    updatedAt: instant().named("updated_at"),
    version: version(),
  });

  const rateLimits = Table.make(resolved.rateLimits, {
    key: Column.text().primaryKey(),
    count: Column.integer(),
    resetAt: instant().named("reset_at"),
    blockedUntil: instant().named("blocked_until").nullable(),
  });

  const tokens = Table.make(resolved.tokens, {
    token: Column.text().primaryKey(),
    purpose: Column.text(),
    userId: Column.text().named("user_id"),
    email: Column.text(),
    createdAt: instant().named("created_at"),
    expiresAt: instant().named("expires_at"),
  });

  const deviceAuthorizations = Table.make(resolved.deviceAuthorizations, {
    deviceCode: Column.text().named("device_code").primaryKey(),
    userCode: Column.text().named("user_code"),
    clientId: Column.text().named("client_id"),
    scopes: json(Schema.Array(Schema.String)),
    status: Column.text(),
    userId: Column.text().named("user_id").nullable(),
    createdAt: instant().named("created_at"),
    expiresAt: instant().named("expires_at"),
    lastPolledAt: instant().named("last_polled_at"),
    interval: Column.integer().named("poll_interval"),
  });

  const core = defineCoreTables(kit, resolved, sqlIndexName);

  return {
    ...core.tables,
    sessions,
    users,
    identifiers,
    apiKeys,
    rateLimits,
    tokens,
    deviceAuthorizations,
    /** The tables and their indexes, for the application's `Database.make(...)`. */
    group: OrmDatabase.group(
      sessions,
      Index.make(`${resolved.sessions}_user_idx`, sessions, [sessions.userId]),
      Index.make(`${resolved.sessions}_expires_idx`, sessions, [sessions.expiresAt]),
      users,
      identifiers,
      Index.make(
        `${resolved.identifiers}_type_value_idx`,
        identifiers,
        [identifiers.type, identifiers.value],
        { unique: true },
      ),
      Index.make(`${resolved.identifiers}_user_idx`, identifiers, [identifiers.userId]),
      apiKeys,
      Index.make(`${resolved.apiKeys}_hash_idx`, apiKeys, [apiKeys.keyHash], { unique: true }),
      Index.make(`${resolved.apiKeys}_user_idx`, apiKeys, [apiKeys.userId]),
      rateLimits,
      Index.make(`${resolved.rateLimits}_reset_idx`, rateLimits, [rateLimits.resetAt]),
      tokens,
      Index.make(`${resolved.tokens}_purpose_user_id_idx`, tokens, [tokens.purpose, tokens.userId]),
      Index.make(`${resolved.tokens}_expires_idx`, tokens, [tokens.expiresAt]),
      deviceAuthorizations,
      Index.make(
        `${resolved.deviceAuthorizations}_user_code_key`,
        deviceAuthorizations,
        [deviceAuthorizations.userCode],
        { unique: true },
      ),
      ...Record.values(core.tables),
      ...core.indexes,
    ),
  };
};

/** The tables under their `auth_*` names. */
export const tables = defineTables();

export type Tables = ReturnType<typeof defineTables>;
