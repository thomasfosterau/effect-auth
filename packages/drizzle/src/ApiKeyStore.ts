/**
 * Drizzle `ApiKeyStore` (a dialect's {@link Tables}, or a table mapped with
 * `defineApiKeyTable`). It stores only the key's digest; `NULL` fields read
 * back absent and instants as `DateTime.Utc`. `recordUse` is one guarded
 * `UPDATE`, which on MySQL needs mysql2's matched-rows count.
 */

import { and, eq, gte, isNull, or, sql } from "drizzle-orm";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Array from "effect/Array";
import * as Record from "effect/Record";
import * as Auth from "@thomasfosterau/effect-auth";
import {
  type ApiKeyColumns,
  type ApiKeyTableInput,
  resolveApiKeyTable,
  writeValues,
} from "./Columns.ts";
import { type DrizzleSelected, DrizzleDatabase } from "./Database.ts";
import { affectedRows, queryRunner } from "./internal.ts";
import { tables as defaultTables } from "./PgSchema.ts";

/** What a key read projects, under the store's own field names. */
type ApiKeyRow = DrizzleSelected<ApiKeyColumns>;

const instant: (value: DateTime.Utc) => Date = DateTime.toDateUtc;

const toDate = (value: DateTime.Utc | undefined): Date | null =>
  value === undefined ? null : instant(value);

const fromColumn = (date: Date | null): DateTime.Utc | null =>
  date === null ? null : DateTime.fromDateUnsafe(date);

/** The optional fields of a row, `NULL`s dropped. */
const optionalFields = (row: ApiKeyRow): Partial<Auth.ApiKey.ApiKey> =>
  Record.filter(
    {
      name: row.name,
      prefix: row.prefix,
      expiresAt: fromColumn(row.expiresAt),
      lastUsedAt: fromColumn(row.lastUsedAt),
      permissions: row.permissions,
      remaining: row.remaining,
      refillAmount: row.refillAmount,
      refillInterval: row.refillInterval,
      refillMax: row.refillMax,
      lastRefillAt: fromColumn(row.lastRefillAt),
    },
    (value) => value !== null,
  );

const rateLimitOf = (row: ApiKeyRow): Pick<Auth.ApiKey.ApiKey, "rateLimit"> =>
  row.rateLimitMaxRequests === null || row.rateLimitWindowMs === null
    ? {}
    : { rateLimit: { maxRequests: row.rateLimitMaxRequests, windowMs: row.rateLimitWindowMs } };

const toApiKey = (row: ApiKeyRow): Auth.ApiKey.ApiKey => ({
  id: row.id,
  start: row.start,
  keyHash: row.keyHash,
  userId: row.userId,
  enabled: row.enabled,
  metadata: row.metadata ?? {},
  createdAt: DateTime.fromDateUnsafe(row.createdAt),
  updatedAt: DateTime.fromDateUnsafe(row.updatedAt),
  ...optionalFields(row),
  ...rateLimitOf(row),
});

/** Every column but the primary key, from a key. */
const mutableValues = (apiKey: Auth.ApiKey.ApiKey) => ({
  userId: apiKey.userId,
  name: apiKey.name ?? null,
  prefix: apiKey.prefix ?? null,
  start: apiKey.start,
  keyHash: apiKey.keyHash,
  enabled: apiKey.enabled,
  expiresAt: toDate(apiKey.expiresAt),
  lastUsedAt: toDate(apiKey.lastUsedAt),
  permissions: apiKey.permissions ?? null,
  metadata: apiKey.metadata,
  remaining: apiKey.remaining ?? null,
  refillAmount: apiKey.refillAmount ?? null,
  refillInterval: apiKey.refillInterval ?? null,
  refillMax: apiKey.refillMax ?? null,
  lastRefillAt: toDate(apiKey.lastRefillAt),
  rateLimitMaxRequests: apiKey.rateLimit?.maxRequests ?? null,
  rateLimitWindowMs: apiKey.rateLimit?.windowMs ?? null,
  updatedAt: instant(apiKey.updatedAt),
});

/** The columns an owner's edit names. */
const changedValues = ({
  expiresAt,
  lastRefillAt,
  rateLimit,
  updatedAt,
  ...plain
}: Auth.ApiKey.ApiKeyChanges) => ({
  ...plain,
  ...(expiresAt !== undefined && { expiresAt: instant(expiresAt) }),
  ...(lastRefillAt !== undefined && { lastRefillAt: instant(lastRefillAt) }),
  ...(rateLimit !== undefined && {
    rateLimitMaxRequests: rateLimit.maxRequests,
    rateLimitWindowMs: rateLimit.windowMs,
  }),
  updatedAt: instant(updatedAt),
});

/** Build an `ApiKeyStore` over the ambient {@link DrizzleDatabase}. */
export const make = (
  tables: ApiKeyTableInput = defaultTables,
): Effect.Effect<typeof Auth.ApiKey.ApiKeyStore.Service, never, DrizzleDatabase> =>
  Effect.gen(function* () {
    const query = queryRunner(yield* DrizzleDatabase);
    const schema = resolveApiKeyTable(tables);
    const table = schema.table;
    const column = schema.columns;

    const one = (label: string, where: ReturnType<typeof eq>) =>
      query(label, (db) => db.select(column).from(table).where(where).limit(1).execute()).pipe(
        Effect.map((rows) => Option.map(Array.head(rows), toApiKey)),
      );

    return {
      create: (apiKey) =>
        query("apiKey.create", (db) =>
          db
            .insert(table)
            .values(
              writeValues(schema, {
                id: apiKey.id,
                createdAt: instant(apiKey.createdAt),
                ...mutableValues(apiKey),
              }),
            )
            .execute(),
        ).pipe(Effect.as(apiKey)),

      get: (id) => one("apiKey.get", eq(column.id, id)),

      getByHash: (keyHash) => one("apiKey.getByHash", eq(column.keyHash, keyHash)),

      // Only the columns `changes` names move, so a concurrent `recordUse`
      // keeps what it spent.
      update: (id, changes) =>
        query("apiKey.update", (db) =>
          db
            .update(table)
            .set(writeValues(schema, changedValues(changes)))
            .where(eq(column.id, id))
            .execute(),
        ).pipe(Effect.andThen(one("apiKey.update.read", eq(column.id, id)))),

      recordUse: (id, use) =>
        Effect.gen(function* () {
          const refill = use.refill;
          const topped =
            refill === undefined
              ? sql`${column.remaining}`
              : refill.max === undefined
                ? sql`${column.remaining} + ${refill.amount}`
                : sql`case when ${column.remaining} + ${refill.amount} > ${refill.max} then ${refill.max} else ${column.remaining} + ${refill.amount} end`;
          const matched = yield* affectedRows(
            "apiKey.recordUse",
            query("apiKey.recordUse", (db) =>
              db
                .update(table)
                .set(
                  writeValues(schema, {
                    remaining: sql`${topped} - 1`,
                    ...(refill !== undefined && { lastRefillAt: instant(refill.to) }),
                    lastUsedAt: instant(use.usedAt),
                    updatedAt: instant(use.usedAt),
                  }),
                )
                .where(
                  and(
                    eq(column.id, id),
                    eq(column.enabled, true),
                    or(isNull(column.expiresAt), gte(column.expiresAt, instant(use.usedAt))),
                    or(isNull(column.remaining), sql`${topped} > 0`),
                    refill === undefined
                      ? undefined
                      : eq(column.lastRefillAt, instant(refill.from)),
                  ),
                )
                .execute(),
            ),
          );

          return matched > 0
            ? yield* one("apiKey.recordUse.read", eq(column.id, id))
            : Option.none<Auth.ApiKey.ApiKey>();
        }),

      delete: (id) =>
        query("apiKey.delete", (db) => db.delete(table).where(eq(column.id, id)).execute()).pipe(
          Effect.asVoid,
        ),

      listByUserId: (userId) =>
        query("apiKey.listByUserId", (db) =>
          db.select(column).from(table).where(eq(column.userId, userId)).execute(),
        ).pipe(Effect.map((rows) => rows.map(toApiKey))),

      deleteByUserId: (userId) =>
        query("apiKey.deleteByUserId", (db) =>
          db.delete(table).where(eq(column.userId, userId)).execute(),
        ).pipe(Effect.asVoid),
    } satisfies typeof Auth.ApiKey.ApiKeyStore.Service;
  });

/** `ApiKeyStore` backed by drizzle, on top of {@link DrizzleDatabase}. */
export const layer = (
  tables: ApiKeyTableInput = defaultTables,
): Layer.Layer<Auth.ApiKey.ApiKeyStore, never, DrizzleDatabase> =>
  Layer.effect(Auth.ApiKey.ApiKeyStore, make(tables));
