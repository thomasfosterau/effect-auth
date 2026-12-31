/**
 * `ApiKeyStore` over effect-orm. `recordUse` refills, spends and stamps a key
 * in one conditional update, so concurrent uses never overspend.
 */

import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Schema from "effect/Schema";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, eq, gt, gte, isNull, or, sql } from "@thomasfosterau/effect-orm";
import * as Expr from "@thomasfosterau/effect-orm/Expr";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import { type ApiKeyRow, changedValues, mutableValues, toApiKey } from "./ApiKeyRows.ts";
import { type ApiKeyTableInput, resolveApiKeyTable, writeValues } from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import { queryRunner, routed, rowsAs } from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";

const asRows = rowsAs<ApiKeyRow>();

const first = (rows: ReadonlyArray<unknown>) => Option.map(Array.head(asRows(rows)), toApiKey);

/** Options for {@link make}. */
export interface MakeOptions {
  /**
   * The table's version column, which `recordUse` moves on with each use, so
   * a write decided from the row before it is refused.
   */
  readonly versionColumn?: OrmTable.AnyColumn;
}

/** `ApiKeyStore` over the API keys table of `tables`. */
export const make = (
  tables: ApiKeyTableInput = defaultTables,
  { versionColumn }: MakeOptions = {},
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

      // Only the columns `changes` names move, so a concurrent `recordUse`
      // keeps what it spent.
      update: (id, changes) =>
        query("apiKey.update", (db) =>
          db
            .update(table)
            .set(writeValues(schema, changedValues(changes)))
            .where(eq(column.id, id))
            .returning(column),
        ).pipe(Effect.map(first)),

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
            .set({
              ...writeValues(schema, {
                remaining: sql`${remaining} - 1`,
                ...(refill !== undefined && { lastRefillAt: refill.to }),
                lastUsedAt: use.usedAt,
                updatedAt: use.usedAt,
              }),
              ...(versionColumn !== undefined && {
                [versionColumn.key]: sql`${versionColumn} + 1`,
              }),
            })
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
