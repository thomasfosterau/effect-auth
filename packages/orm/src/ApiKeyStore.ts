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
import {
  type ApiKeyPermissions,
  type ApiKeyTableInput,
  resolveApiKeyTable,
  writeValues,
} from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import { presentKeys, queryRunner, routed, rowsAs } from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";

interface ApiKeyRow {
  readonly id: string;
  readonly userId: string;
  readonly name: string | null;
  readonly prefix: string | null;
  readonly start: string;
  readonly keyHash: string;
  readonly enabled: boolean;
  readonly expiresAt: DateTime.Utc | null;
  readonly lastUsedAt: DateTime.Utc | null;
  readonly permissions: ApiKeyPermissions | null;
  readonly metadata: Auth.Types.JsonObject | null;
  readonly remaining: number | null;
  readonly refillAmount: number | null;
  readonly refillInterval: number | null;
  readonly refillMax: number | null;
  readonly lastRefillAt: DateTime.Utc | null;
  readonly rateLimitMaxRequests: number | null;
  readonly rateLimitWindowMs: number | null;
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
  metadata: row.metadata ?? {},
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
  }),
  ...(row.rateLimitMaxRequests !== null &&
    row.rateLimitWindowMs !== null && {
      rateLimit: { maxRequests: row.rateLimitMaxRequests, windowMs: row.rateLimitWindowMs },
    }),
});

const first = (rows: ReadonlyArray<unknown>) => Option.map(Arr.head(asRows(rows)), toApiKey);

const mutableValues = (apiKey: Auth.ApiKey.ApiKey) => ({
  userId: apiKey.userId,
  name: apiKey.name ?? null,
  prefix: apiKey.prefix ?? null,
  start: apiKey.start,
  keyHash: apiKey.keyHash,
  enabled: apiKey.enabled,
  expiresAt: apiKey.expiresAt ?? null,
  lastUsedAt: apiKey.lastUsedAt ?? null,
  permissions: apiKey.permissions ?? null,
  metadata: apiKey.metadata,
  remaining: apiKey.remaining ?? null,
  refillAmount: apiKey.refillAmount ?? null,
  refillInterval: apiKey.refillInterval ?? null,
  refillMax: apiKey.refillMax ?? null,
  lastRefillAt: apiKey.lastRefillAt ?? null,
  rateLimitMaxRequests: apiKey.rateLimit?.maxRequests ?? null,
  rateLimitWindowMs: apiKey.rateLimit?.windowMs ?? null,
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
        const remaining = topped.as(Schema.NullOr(Schema.Finite));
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
