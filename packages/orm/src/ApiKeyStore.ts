/**
 * `ApiKeyStore` over effect-orm. `recordUse` refills, spends and stamps a key
 * in one conditional update, so concurrent uses never overspend.
 */

import * as Arr from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, eq, gt, gte, isNull, or, sql } from "@thomasfosterau/effect-orm";
import * as Expr from "@thomasfosterau/effect-orm/Expr";
import {
  type ApiKeyPermissions,
  type ApiKeyTableInput,
  resolveApiKeyTable,
  writeValues,
} from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import {
  presentKeys,
  queryRunner,
  routed,
  rowsAs,
  valueOption,
  valueOrElse,
  writeOptional,
} from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";

interface ApiKeyRow {
  readonly id: string;
  readonly userId: string;
  readonly name: string | Option.Option<string>;
  readonly prefix: string | Option.Option<string>;
  readonly start: string;
  readonly keyHash: string;
  readonly enabled: boolean;
  readonly expiresAt: DateTime.Utc | Option.Option<DateTime.Utc>;
  readonly lastUsedAt: DateTime.Utc | Option.Option<DateTime.Utc>;
  readonly permissions: ApiKeyPermissions | Option.Option<ApiKeyPermissions>;
  readonly metadata: Auth.Types.JsonObject | Option.Option<Auth.Types.JsonObject>;
  readonly remaining: number | Option.Option<number>;
  readonly refillAmount: number | Option.Option<number>;
  readonly refillInterval: number | Option.Option<number>;
  readonly refillMax: number | Option.Option<number>;
  readonly lastRefillAt: DateTime.Utc | Option.Option<DateTime.Utc>;
  readonly rateLimitMaxRequests: number | Option.Option<number>;
  readonly rateLimitWindowMs: number | Option.Option<number>;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
}

const asRows = rowsAs<ApiKeyRow>();

const toApiKey = (row: ApiKeyRow): Auth.ApiKey.ApiKey => ({
  id: row.id,
  start: row.start,
  keyHash: row.keyHash,
  userId: row.userId,
  enabled: row.enabled,
  metadata: valueOrElse(row.metadata, () => ({})),
  createdAt: row.createdAt,
  updatedAt: row.updatedAt,
  ...presentKeys({
    name: row.name,
    prefix: row.prefix,
    expiresAt: row.expiresAt,
    lastUsedAt: row.lastUsedAt,
    permissions: row.permissions,
    remaining: row.remaining,
    refillAmount: row.refillAmount,
    refillInterval: row.refillInterval,
    refillMax: row.refillMax,
    lastRefillAt: row.lastRefillAt,
    rateLimit: Option.all({
      maxRequests: valueOption(row.rateLimitMaxRequests),
      windowMs: valueOption(row.rateLimitWindowMs),
    }),
  }),
});

const first = (rows: ReadonlyArray<unknown>) => Option.map(Arr.head(asRows(rows)), toApiKey);

const mutableValues = (apiKey: Auth.ApiKey.ApiKey) => ({
  userId: apiKey.userId,
  name: writeOptional(apiKey.name),
  prefix: writeOptional(apiKey.prefix),
  start: apiKey.start,
  keyHash: apiKey.keyHash,
  enabled: apiKey.enabled,
  expiresAt: writeOptional(apiKey.expiresAt),
  lastUsedAt: writeOptional(apiKey.lastUsedAt),
  permissions: writeOptional(apiKey.permissions),
  metadata: apiKey.metadata,
  remaining: writeOptional(apiKey.remaining),
  refillAmount: writeOptional(apiKey.refillAmount),
  refillInterval: writeOptional(apiKey.refillInterval),
  refillMax: writeOptional(apiKey.refillMax),
  lastRefillAt: writeOptional(apiKey.lastRefillAt),
  rateLimitMaxRequests: writeOptional(apiKey.rateLimit?.maxRequests),
  rateLimitWindowMs: writeOptional(apiKey.rateLimit?.windowMs),
  updatedAt: apiKey.updatedAt,
});

/** `ApiKeyStore` over the API keys table of `tables`. */
export const make = (
  tables: ApiKeyTableInput = defaultTables,
): Effect.Effect<typeof Auth.ApiKey.ApiKeyStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const handle = yield* OrmDatabase;
    const query = queryRunner(handle);
    const read = routed(handle);
    const schema = resolveApiKeyTable(tables);
    const table = schema.table;
    const column = schema.columns;

    const one = (label: string, where: ReturnType<typeof eq>) =>
      query(label, (db) =>
        read(db.select(column).from(table).where(where).limit(1)).asEffect(),
      ).pipe(Effect.map(first));

    return {
      create: (apiKey) =>
        query("apiKey.create", (db) =>
          db.insert(table).values(
            writeValues(schema, {
              id: apiKey.id,
              createdAt: apiKey.createdAt,
              ...mutableValues(apiKey),
            }),
          ),
        ).pipe(Effect.as(apiKey)),

      get: (id) => one("apiKey.get", eq(column.id, id)),

      getByHash: (keyHash) => one("apiKey.getByHash", eq(column.keyHash, keyHash)),

      update: (apiKey) =>
        query("apiKey.update", (db) =>
          db
            .update(table)
            .set(writeValues(schema, mutableValues(apiKey)))
            .where(eq(column.id, apiKey.id)),
        ).pipe(Effect.as(apiKey)),

      recordUse: (id, use) => {
        const refill = use.refill;
        const topped =
          refill === undefined
            ? sql`${column.remaining}`
            : refill.max === undefined
              ? sql`${column.remaining} + ${refill.amount}`
              : sql`case when ${column.remaining} + ${refill.amount} > ${refill.max} then ${refill.max} else ${column.remaining} + ${refill.amount} end`;
        const remaining = topped.as(Expr.nullable(Schema.Finite));
        return query("apiKey.recordUse", (db) =>
          db
            .update(table)
            .set(
              writeValues(schema, {
                remaining: sql`${remaining} - 1`,
                ...(refill !== undefined && { lastRefillAt: refill.to }),
                lastUsedAt: use.usedAt,
                updatedAt: use.usedAt,
              }),
            )
            .where(
              and(
                eq(column.id, id),
                eq(column.enabled, true),
                or(isNull(column.expiresAt), gte(column.expiresAt, use.usedAt)),
                or(isNull(column.remaining), gt(remaining, 0)),
                ...(refill === undefined ? [] : [eq(column.lastRefillAt, refill.from)]),
              ),
            )
            .returning(column),
        ).pipe(Effect.map(first));
      },

      delete: (id) =>
        query("apiKey.delete", (db) => db.deleteFrom(table).where(eq(column.id, id))).pipe(
          Effect.asVoid,
        ),

      listByUserId: (userId) =>
        query("apiKey.listByUserId", (db) =>
          read(db.select(column).from(table).where(eq(column.userId, userId))).asEffect(),
        ).pipe(Effect.map((rows) => asRows(rows).map(toApiKey))),

      deleteByUserId: (userId) =>
        query("apiKey.deleteByUserId", (db) =>
          db.deleteFrom(table).where(eq(column.userId, userId)),
        ).pipe(Effect.asVoid),
    } satisfies typeof Auth.ApiKey.ApiKeyStore.Service;
  });

/** `ApiKeyStore` as a layer. */
export const layer = (
  tables: ApiKeyTableInput = defaultTables,
): Layer.Layer<Auth.ApiKey.ApiKeyStore, never, OrmDatabase> =>
  Layer.effect(Auth.ApiKey.ApiKeyStore, make(tables));
