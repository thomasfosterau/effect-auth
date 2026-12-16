/**
 * Mapping the stores' fields onto an application's own effect-orm tables. A
 * mapping names, for each field a store reads or writes, the key of the
 * table's column that holds it; the column must read back as the field's type.
 */

import * as Arr from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Option from "effect/Option";
import * as R from "effect/Record";
import * as Result from "effect/Result";
import * as Schema from "effect/Schema";
import type * as Auth from "../../index.ts";
import * as OrmTable from "@thomasfosterau/effect-orm/Table";

// ---------------------------------------------------------------------------
// Picking a column by the value it reads back as
// ---------------------------------------------------------------------------

/**
 * The keys of `T`'s columns that read back as `V`. A table with no such column
 * resolves to `never`, and the mapping does not type-check.
 */
export type ColumnKey<T extends OrmTable.AnyTable, V> = {
  [K in keyof OrmTable.Columns<T>]-?: OrmTable.ColumnType<OrmTable.Columns<T>[K]> extends V
    ? K
    : never;
}[keyof OrmTable.Columns<T>] &
  string;

/** A table and the column key of each field a store uses. */
export interface TableSpec<T extends OrmTable.AnyTable, Names> {
  readonly table: T;
  readonly columns: Names;
}

/** A resolved mapping: the table, and the column of each mapped field. */
export interface TableSchema<Field extends string> {
  readonly table: OrmTable.AnyTable;
  readonly columns: { readonly [K in Field]: OrmTable.AnyColumn };
}

/** A mapping that does not fit its table. */
export class SchemaMappingError extends Schema.TaggedError<
  SchemaMappingError,
  { readonly brand: unique symbol }
>()("SchemaMappingError", {
  message: Schema.String,
}) {}

const columnOf = (table: OrmTable.AnyTable, key: string): OrmTable.AnyColumn =>
  Option.getOrThrowWith(
    OrmTable.column(table, key),
    () =>
      new SchemaMappingError({
        message: `table ${OrmTable.getName(table)} has no column ${key}`,
      }),
  );

/**
 * Resolve a spec's column keys to the table's columns. An optional field left
 * unmapped is absent.
 */
export const resolveTable = <Field extends string>(spec: {
  readonly table: OrmTable.AnyTable;
  readonly columns: object;
}): TableSchema<Field> => {
  // SAFETY: every spec types `columns` as a record of `ColumnKey`s (or absent,
  // for an optional field).
  const names = spec.columns as Readonly<Record<string, string | undefined>>;
  const columns = R.map(
    R.filter(names, (key): key is string => key !== undefined),
    (key) => columnOf(spec.table, key),
  );
  // SAFETY: each column was named through a `ColumnKey`, checked at the
  // caller's call site to read back as the field needs.
  return { table: spec.table, columns: columns as TableSchema<Field>["columns"] };
};

/**
 * `values`, keyed by field, re-keyed to the table's column keys for
 * `insert(...).values` and `update(...).set`. Fields the mapping leaves out
 * are dropped.
 */
// oxlint-disable effect/no-unsafe-dictionary-type -- column values: each column's own type is lost through `AnyColumn`, and effect-orm encodes them
export const writeValues = <Field extends string>(
  schema: { readonly columns: { readonly [K in Field]?: OrmTable.AnyColumn | undefined } },
  values: Partial<Readonly<Record<Field, unknown>>>,
): Record<string, unknown> => {
  const columns: Readonly<Record<string, OrmTable.AnyColumn | undefined>> = schema.columns;
  const record: Readonly<Record<string, unknown>> = values;
  const entries = R.toEntries(record);
  return R.fromEntries(
    Arr.filterMap(entries, ([field, value]) => {
      const column = columns[field];
      return column === undefined || value === undefined
        ? Result.failVoid
        : Result.succeed([column.key, value] as const);
    }),
  );
};
// oxlint-enable effect/no-unsafe-dictionary-type

// ---------------------------------------------------------------------------
// Sessions, users, identifiers
// ---------------------------------------------------------------------------

/** A JSON object column, `NULL` read as `{}`. */
type JsonObject = Auth.Types.JsonObject;

export interface SessionColumnNames<T extends OrmTable.AnyTable> {
  readonly id: ColumnKey<T, string>;
  readonly userId: ColumnKey<T, string>;
  readonly expiresAt: ColumnKey<T, DateTime.Utc>;
  readonly createdAt: ColumnKey<T, DateTime.Utc>;
  readonly lastActivityAt: ColumnKey<T, DateTime.Utc>;
  readonly attributes: ColumnKey<T, JsonObject | null>;
}

export interface UserColumnNames<T extends OrmTable.AnyTable> {
  readonly id: ColumnKey<T, string>;
  readonly name: ColumnKey<T, string | null>;
  readonly image: ColumnKey<T, string | null>;
  /** The attribute bag; leave it out when every attribute is promoted. */
  readonly attributes?: ColumnKey<T, JsonObject | null>;
  readonly createdAt: ColumnKey<T, DateTime.Utc>;
  readonly updatedAt: ColumnKey<T, DateTime.Utc>;
  /** Needed by `EmailPasswordStore`. */
  readonly passwordHash?: ColumnKey<T, string | null>;
}

export interface IdentifierColumnNames<T extends OrmTable.AnyTable> {
  readonly id: ColumnKey<T, string>;
  readonly userId: ColumnKey<T, string>;
  readonly type: ColumnKey<T, string>;
  readonly value: ColumnKey<T, string>;
  readonly verified: ColumnKey<T, boolean>;
  readonly verifiedAt: ColumnKey<T, DateTime.Utc | null>;
  readonly createdAt: ColumnKey<T, DateTime.Utc>;
}

export type SessionField = keyof SessionColumnNames<OrmTable.AnyTable>;
export type UserField = keyof UserColumnNames<OrmTable.AnyTable>;
export type IdentifierField = keyof IdentifierColumnNames<OrmTable.AnyTable>;

/** A promoted attribute's value: a scalar of its own column. */
export type PromotedValue = string | number | boolean | null;

export type SessionSchema = TableSchema<SessionField>;

/**
 * The users mapping. `attributes` and `passwordHash` may be unmapped, and
 * `promoted` maps attribute names to columns of their own.
 */
export interface UserSchema {
  readonly table: OrmTable.AnyTable;
  readonly columns: {
    readonly [K in UserField]: K extends "attributes" | "passwordHash"
      ? OrmTable.AnyColumn | undefined
      : OrmTable.AnyColumn;
  };
  readonly promoted: Readonly<Record<string, OrmTable.AnyColumn>>;
}

export type IdentifierSchema = TableSchema<IdentifierField>;

/** The sign-in tables, resolved. */
export interface AuthSchema {
  readonly _tag: "AuthSchema";
  readonly sessions: SessionSchema;
  readonly users: UserSchema;
  readonly identifiers: Option.Option<IdentifierSchema>;
}

export interface AuthSchemaSpec<
  S extends OrmTable.AnyTable,
  U extends OrmTable.AnyTable,
  I extends OrmTable.AnyTable,
> {
  readonly sessions: TableSpec<S, SessionColumnNames<S>>;
  readonly users: TableSpec<U, UserColumnNames<U>> & {
    /** Attributes held in columns of their own, by attribute name. */
    readonly promoted?: Readonly<Record<string, ColumnKey<U, PromotedValue>>>;
  };
  /** Leave out when `SingleTableIdentifierStore` holds the address on the user. */
  readonly identifiers?: TableSpec<I, IdentifierColumnNames<I>>;
}

/**
 * Map the sign-in stores onto an application's own tables.
 *
 * @example
 * ```ts
 * import * as Auth from "@thomasfosterau/effect-auth";
 * import { Column, Table } from "@thomasfosterau/effect-orm-pg";
 * import * as Sql from "@thomasfosterau/effect-auth/sql/pg";
 *
 * const accounts = Table.make("accounts", {
 *   uid: Column.text().primaryKey(),
 *   displayName: Column.text().nullable(),
 *   avatar: Column.text().nullable(),
 *   role: Column.text().nullable(),
 *   created: Column.timestamp(),
 *   updated: Column.timestamp(),
 * });
 * const logins = Table.make("logins", {
 *   token: Column.text().primaryKey(),
 *   uid: Column.text(),
 *   expires: Column.timestamp(),
 *   created: Column.timestamp(),
 *   seen: Column.timestamp(),
 *   data: Column.jsonb(Auth.Types.JsonObject).default({}),
 * });
 *
 * // `role` is read and written as `user.attributes.role`.
 * const schema = Sql.Columns.defineSchema({
 *   sessions: {
 *     table: logins,
 *     columns: {
 *       id: "token",
 *       userId: "uid",
 *       expiresAt: "expires",
 *       createdAt: "created",
 *       lastActivityAt: "seen",
 *       attributes: "data",
 *     },
 *   },
 *   users: {
 *     table: accounts,
 *     columns: {
 *       id: "uid",
 *       name: "displayName",
 *       image: "avatar",
 *       createdAt: "created",
 *       updatedAt: "updated",
 *     },
 *     promoted: { role: "role" },
 *   },
 * });
 * const stores = Sql.Layers.layer(schema);
 * ```
 */
export const defineSchema = <
  S extends OrmTable.AnyTable,
  U extends OrmTable.AnyTable,
  I extends OrmTable.AnyTable,
>(
  spec: AuthSchemaSpec<S, U, I>,
): AuthSchema => {
  // oxlint-disable-next-line effect/no-known-value-widening -- searched by value, where each field's own column type is irrelevant
  const fixed: Readonly<Record<string, string | undefined>> = { ...spec.users.columns };
  const clashes = Arr.getSomes(
    R.collect(spec.users.promoted ?? {}, (attribute, key) =>
      R.findFirst(fixed, (mapped) => mapped === key).pipe(
        Option.map(([field]) => `"${attribute}" onto "${key}", the ${field} column`),
      ),
    ),
  );
  if (Arr.isReadonlyArrayNonEmpty(clashes)) {
    throw new SchemaMappingError({
      message:
        `defineSchema: users.promoted maps ${clashes.join(", ")}. ` +
        "The stores write those columns as fixed fields, so a promoted attribute would overwrite them. " +
        "Map each promoted attribute to a column of its own.",
    });
  }
  const users = resolveTable<UserField>(spec.users);
  return {
    _tag: "AuthSchema",
    sessions: resolveTable<SessionField>(spec.sessions),
    users: {
      ...users,
      promoted: R.map(spec.users.promoted ?? {}, (key) => columnOf(spec.users.table, key)),
    },
    identifiers: Option.map(Option.fromUndefinedOr(spec.identifiers), (identifiers) =>
      resolveTable<IdentifierField>(identifiers),
    ),
  };
};

// ---------------------------------------------------------------------------
// The stores beyond sign-in
// ---------------------------------------------------------------------------

/** `ApiKey.permissions`. */
export type ApiKeyPermissions = Readonly<Record<string, ReadonlyArray<string>>>;

/** What a row of the tokens table is for. */
export type TokenPurpose = "email-verification" | "password-reset";

export interface ApiKeyColumnNames<T extends OrmTable.AnyTable> {
  readonly id: ColumnKey<T, string>;
  readonly userId: ColumnKey<T, string>;
  readonly name: ColumnKey<T, string | null>;
  readonly prefix: ColumnKey<T, string | null>;
  readonly start: ColumnKey<T, string>;
  readonly keyHash: ColumnKey<T, string>;
  readonly enabled: ColumnKey<T, boolean>;
  readonly expiresAt: ColumnKey<T, DateTime.Utc | null>;
  readonly lastUsedAt: ColumnKey<T, DateTime.Utc | null>;
  readonly permissions: ColumnKey<T, ApiKeyPermissions | null>;
  readonly metadata: ColumnKey<T, JsonObject | null>;
  readonly remaining: ColumnKey<T, number | null>;
  readonly refillAmount: ColumnKey<T, number | null>;
  readonly refillInterval: ColumnKey<T, number | null>;
  readonly refillMax: ColumnKey<T, number | null>;
  readonly lastRefillAt: ColumnKey<T, DateTime.Utc | null>;
  readonly rateLimitMaxRequests: ColumnKey<T, number | null>;
  readonly rateLimitWindowMs: ColumnKey<T, number | null>;
  readonly createdAt: ColumnKey<T, DateTime.Utc>;
  readonly updatedAt: ColumnKey<T, DateTime.Utc>;
}

export interface TokenColumnNames<T extends OrmTable.AnyTable> {
  readonly token: ColumnKey<T, string>;
  readonly purpose: ColumnKey<T, string>;
  readonly userId: ColumnKey<T, string>;
  readonly email: ColumnKey<T, string>;
  readonly createdAt: ColumnKey<T, DateTime.Utc>;
  readonly expiresAt: ColumnKey<T, DateTime.Utc>;
}

export interface RateLimitColumnNames<T extends OrmTable.AnyTable> {
  readonly key: ColumnKey<T, string>;
  readonly count: ColumnKey<T, number>;
  readonly resetAt: ColumnKey<T, DateTime.Utc>;
  readonly blockedUntil: ColumnKey<T, DateTime.Utc | null>;
}

export interface DeviceAuthorizationColumnNames<T extends OrmTable.AnyTable> {
  readonly deviceCode: ColumnKey<T, string>;
  readonly userCode: ColumnKey<T, string>;
  readonly clientId: ColumnKey<T, string>;
  readonly scopes: ColumnKey<T, ReadonlyArray<string>>;
  readonly status: ColumnKey<T, string>;
  readonly userId: ColumnKey<T, string | null>;
  readonly createdAt: ColumnKey<T, DateTime.Utc>;
  readonly expiresAt: ColumnKey<T, DateTime.Utc>;
  readonly lastPolledAt: ColumnKey<T, DateTime.Utc>;
  readonly interval: ColumnKey<T, number>;
}

export type ApiKeySchema = TableSchema<keyof ApiKeyColumnNames<OrmTable.AnyTable>> & {
  readonly _tag: "ApiKeySchema";
};
export type TokenSchema = TableSchema<keyof TokenColumnNames<OrmTable.AnyTable>> & {
  readonly _tag: "TokenSchema";
};
export type RateLimitSchema = TableSchema<keyof RateLimitColumnNames<OrmTable.AnyTable>> & {
  readonly _tag: "RateLimitSchema";
};
export type DeviceAuthorizationSchema = TableSchema<
  keyof DeviceAuthorizationColumnNames<OrmTable.AnyTable>
> & { readonly _tag: "DeviceAuthorizationSchema" };

/** Map `ApiKeyStore` onto an application's own table. */
export const defineApiKeyTable = <T extends OrmTable.AnyTable>(
  spec: TableSpec<T, ApiKeyColumnNames<T>>,
): ApiKeySchema => ({ _tag: "ApiKeySchema", ...resolveTable(spec) });

/** Map the email-verification and password-reset stores onto an application's own table. */
export const defineTokenTable = <T extends OrmTable.AnyTable>(
  spec: TableSpec<T, TokenColumnNames<T>>,
): TokenSchema => ({ _tag: "TokenSchema", ...resolveTable(spec) });

/** Map `RateLimitStore` onto an application's own table. */
export const defineRateLimitTable = <T extends OrmTable.AnyTable>(
  spec: TableSpec<T, RateLimitColumnNames<T>>,
): RateLimitSchema => ({ _tag: "RateLimitSchema", ...resolveTable(spec) });

/** Map `DeviceAuthorizationStore` onto an application's own table. */
export const defineDeviceAuthorizationTable = <T extends OrmTable.AnyTable>(
  spec: TableSpec<T, DeviceAuthorizationColumnNames<T>>,
): DeviceAuthorizationSchema => ({ _tag: "DeviceAuthorizationSchema", ...resolveTable(spec) });

// ---------------------------------------------------------------------------
// This package's own tables
// ---------------------------------------------------------------------------

/**
 * The tables `Tables.defineTables` of `./sql/pg` and `./sql/sqlite` declare, whose column
 * keys are the stores' field names.
 */
export interface Tables {
  readonly sessions: OrmTable.AnyTable;
  readonly users: OrmTable.AnyTable;
  readonly identifiers: OrmTable.AnyTable;
  readonly apiKeys: OrmTable.AnyTable;
  readonly rateLimits: OrmTable.AnyTable;
  readonly tokens: OrmTable.AnyTable;
  readonly deviceAuthorizations: OrmTable.AnyTable;
}

const sameNames = <const F extends string>(fields: ReadonlyArray<F>): Record<F, F> =>
  // SAFETY: one entry per field, each mapped to itself.
  R.fromEntries(fields.map((field) => [field, field] as const)) as Record<F, F>;

/** The mapping of this package's own tables. */
export const fromTables = (tables: Tables): AuthSchema => ({
  _tag: "AuthSchema",
  sessions: resolveTable({
    table: tables.sessions,
    columns: sameNames(["id", "userId", "expiresAt", "createdAt", "lastActivityAt", "attributes"]),
  }),
  users: {
    ...resolveTable<UserField>({
      table: tables.users,
      columns: sameNames([
        "id",
        "name",
        "image",
        "attributes",
        "createdAt",
        "updatedAt",
        "passwordHash",
      ]),
    }),
    promoted: {},
  },
  identifiers: Option.some(
    resolveTable({
      table: tables.identifiers,
      columns: sameNames(["id", "userId", "type", "value", "verified", "verifiedAt", "createdAt"]),
    }),
  ),
});

/** What the sign-in stores take: this package's tables, or a mapping. */
export type SchemaInput = Tables | AuthSchema;

export const resolveSchema = (input: SchemaInput): AuthSchema =>
  "_tag" in input ? input : fromTables(input);

/** The identifiers mapping, which `IdentifierStore` needs. */
export const resolveIdentifiers = (input: SchemaInput): IdentifierSchema =>
  Option.getOrThrowWith(
    resolveSchema(input).identifiers,
    () =>
      new SchemaMappingError({
        message:
          "defineSchema: the mapping names no identifiers table, so IdentifierStore has nothing " +
          "to query. Map `identifiers`, or provide SingleTableIdentifierStore for an application " +
          "whose users row holds the address.",
      }),
  );

export type ApiKeyTableInput = Tables | ApiKeySchema;
export type TokenTableInput = Tables | TokenSchema;
export type RateLimitTableInput = Tables | RateLimitSchema;
export type DeviceAuthorizationTableInput = Tables | DeviceAuthorizationSchema;

export const resolveApiKeyTable = (input: ApiKeyTableInput): ApiKeySchema =>
  "_tag" in input
    ? input
    : {
        _tag: "ApiKeySchema",
        ...resolveTable({
          table: input.apiKeys,
          columns: sameNames([
            "id",
            "userId",
            "name",
            "prefix",
            "start",
            "keyHash",
            "enabled",
            "expiresAt",
            "lastUsedAt",
            "permissions",
            "metadata",
            "remaining",
            "refillAmount",
            "refillInterval",
            "refillMax",
            "lastRefillAt",
            "rateLimitMaxRequests",
            "rateLimitWindowMs",
            "createdAt",
            "updatedAt",
          ]),
        }),
      };

export const resolveTokenTable = (input: TokenTableInput): TokenSchema =>
  "_tag" in input
    ? input
    : {
        _tag: "TokenSchema",
        ...resolveTable({
          table: input.tokens,
          columns: sameNames(["token", "purpose", "userId", "email", "createdAt", "expiresAt"]),
        }),
      };

export const resolveRateLimitTable = (input: RateLimitTableInput): RateLimitSchema =>
  "_tag" in input
    ? input
    : {
        _tag: "RateLimitSchema",
        ...resolveTable({
          table: input.rateLimits,
          columns: sameNames(["key", "count", "resetAt", "blockedUntil"]),
        }),
      };

export const resolveDeviceAuthorizationTable = (
  input: DeviceAuthorizationTableInput,
): DeviceAuthorizationSchema =>
  "_tag" in input
    ? input
    : {
        _tag: "DeviceAuthorizationSchema",
        ...resolveTable({
          table: input.deviceAuthorizations,
          columns: sameNames([
            "deviceCode",
            "userCode",
            "clientId",
            "scopes",
            "status",
            "userId",
            "createdAt",
            "expiresAt",
            "lastPolledAt",
            "interval",
          ]),
        }),
      };
