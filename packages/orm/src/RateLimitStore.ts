/**
 * `RateLimitStore` over effect-orm: fixed-window counters, and token buckets
 * stored in the same table under `<key>#bucket`.
 */

import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import type * as Expr from "@thomasfosterau/effect-orm/Expr";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import { and, eq, inArray, isNull, lte, or, sql } from "@thomasfosterau/effect-orm";
import { type RateLimitTableInput, resolveRateLimitTable, writeValues } from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import {
  landed,
  presentKeys,
  queryRunner,
  rowsAs,
  valueOption,
  writeOptional,
} from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";

interface RateLimitRow {
  readonly key: string;
  readonly count: number;
  readonly resetAt: DateTime.Utc;
  readonly blockedUntil: DateTime.Utc | Option.Option<DateTime.Utc>;
}

type RateLimitWrite = Partial<{
  readonly [K in keyof RateLimitRow]: OrmTable.WriteValue<RateLimitRow[K]> | Expr.AnyExpr;
}>;

const asRows = rowsAs<RateLimitRow>();

const toEntry = (row: RateLimitRow): Auth.RateLimit.RateLimitEntry => ({
  key: row.key,
  count: row.count,
  resetAt: DateTime.toEpochMillis(row.resetAt),
  ...presentKeys({
    blockedUntil: Option.map(valueOption(row.blockedUntil), DateTime.toEpochMillis),
  }),
});

const instant = (millis: number): DateTime.Utc => DateTime.makeUnsafe(millis);

const bucketKey = (key: string): string => `${key}#bucket`;

const bucketValues = (
  take: Auth.RateLimit.TokenTake,
  config: Auth.RateLimit.TokenBucketConfig,
) => ({
  count: take.granted ? take.state.tokens : -1,
  resetAt: instant(take.state.refilledAt),
  blockedUntil: instant(Auth.RateLimit.bucketFullAt(take.state, config)),
});

const toBucket = (entry: Auth.RateLimit.RateLimitEntry): Auth.RateLimit.TokenBucketState => ({
  tokens: Math.max(0, entry.count),
  refilledAt: entry.resetAt,
});

/** How many times a take retries a bucket that changed under it. */
const takeAttempts = 8;

/** `RateLimitStore` over the rate limits table of `tables`. */
export const make = (
  tables: RateLimitTableInput = defaultTables,
): Effect.Effect<typeof Auth.RateLimit.RateLimitStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const query = queryRunner(yield* OrmDatabase);
    const schema = resolveRateLimitTable(tables);
    const table = schema.table;
    const column = schema.columns;

    // Rate limits read their own writes, so every read goes to the primary.
    const get = (key: string, label: string) =>
      query(label, (db) =>
        db.select(column).from(table).where(eq(column.key, key)).limit(1).primary().asEffect(),
      ).pipe(Effect.map((rows) => Option.map(Array.head(asRows(rows)), toEntry)));

    const upsert = (label: string, key: string, insert: RateLimitWrite, set: RateLimitWrite) =>
      query(label, (db) =>
        db
          .insert(table)
          .values(writeValues(schema, { key, ...insert }))
          .onConflictDoUpdate({ target: column.key, set: writeValues(schema, set) })
          .returning({ count: column.count }),
      ).pipe(Effect.map(rowsAs<{ readonly count: number }>()));

    return {
      get: (key) => get(key, "rateLimit.get"),

      set: (key, entry) => {
        const values = {
          count: entry.count,
          resetAt: instant(entry.resetAt),
          blockedUntil: writeOptional(
            entry.blockedUntil === undefined ? undefined : instant(entry.blockedUntil),
          ),
        };
        return upsert("rateLimit.set", key, values, values).pipe(Effect.asVoid);
      },

      increment: (key, ttl) =>
        Effect.gen(function* () {
          const now = yield* DateTime.now;
          const resetAt = DateTime.add(now, { seconds: ttl });
          yield* query("rateLimit.increment.reopen", (db) =>
            db
              .update(table)
              .set(writeValues(schema, { count: 0, resetAt, blockedUntil: Option.none() }))
              .where(and(eq(column.key, key), lte(column.resetAt, now))),
          );
          const counted = yield* upsert(
            "rateLimit.increment",
            key,
            { count: 1, resetAt, blockedUntil: Option.none() },
            { count: sql`${column.count} + 1` },
          );

          return Option.match(Array.head(counted), { onNone: () => 1, onSome: (row) => row.count });
        }),

      delete: (key) =>
        query("rateLimit.delete", (db) => db.deleteFrom(table).where(eq(column.key, key))).pipe(
          Effect.asVoid,
        ),

      // A compare-and-set on the bucket's count and refill time: a take that
      // lost the race to another re-reads and tries again.
      takeToken: (key, config, now) => {
        const stored = bucketKey(key);
        const attempt = (
          left: number,
        ): Effect.Effect<Auth.RateLimit.TokenTake, Auth.Errors.AuthError> =>
          Effect.gen(function* () {
            const found = yield* get(stored, "rateLimit.takeToken.read");
            if (Option.isNone(found)) {
              yield* query("rateLimit.takeToken.create", (db) =>
                db
                  .insert(table)
                  .values(
                    writeValues(schema, {
                      key: stored,
                      count: config.capacity,
                      resetAt: instant(now),
                      blockedUntil: instant(now),
                    }),
                  )
                  .onConflictDoNothing({ target: column.key }),
              );
            } else {
              const entry = found.value;
              const take = Auth.RateLimit.takeFromBucket(Option.some(toBucket(entry)), config, now);
              const values = bucketValues(take, config);
              if (
                values.count === entry.count &&
                DateTime.toEpochMillis(values.resetAt) === entry.resetAt &&
                DateTime.toEpochMillis(values.blockedUntil) === entry.blockedUntil
              ) {
                return take;
              }
              const rows = yield* query("rateLimit.takeToken", (db) =>
                db
                  .update(table)
                  .set(writeValues(schema, values))
                  .where(
                    and(
                      eq(column.key, stored),
                      eq(column.count, entry.count),
                      eq(column.resetAt, instant(entry.resetAt)),
                    ),
                  )
                  .returning({ key: column.key }),
              );
              if (landed(rows)) return take;
            }
            if (left <= 1) {
              return yield* new Auth.Errors.AuthError({
                message: "effect-orm rateLimit.takeToken: the bucket kept changing under the take",
              });
            }
            return yield* attempt(left - 1);
          });
        return attempt(takeAttempts);
      },
    } satisfies typeof Auth.RateLimit.RateLimitStore.Service;
  });

/** `RateLimitStore` as a layer. */
export const layer = (
  tables: RateLimitTableInput = defaultTables,
): Layer.Layer<Auth.RateLimit.RateLimitStore, never, OrmDatabase> =>
  Layer.effect(Auth.RateLimit.RateLimitStore, make(tables));

/** Options for {@link purgeExpired}. */
export interface PurgeExpiredOptions {
  /** Delete at most this many rows, for a sweep that keeps each statement short. */
  readonly limit?: number;
}

/**
 * Delete the counters whose window has passed and that block nothing, for a
 * scheduled sweep.
 */
export const purgeExpired = (
  tables: RateLimitTableInput = defaultTables,
  options?: PurgeExpiredOptions,
): Effect.Effect<void, Auth.Errors.AuthError, OrmDatabase> =>
  Effect.gen(function* () {
    const limit = options?.limit;
    if (limit !== undefined && !(Number.isSafeInteger(limit) && limit > 0)) {
      return yield* new Auth.Errors.AuthError({
        message: `purgeExpired limit must be a positive integer, got ${String(limit)}`,
      });
    }
    const query = queryRunner(yield* OrmDatabase);
    const schema = resolveRateLimitTable(tables);
    const table = schema.table;
    const column = schema.columns;
    const now = yield* DateTime.now;
    const spent = and(
      lte(column.resetAt, now),
      or(isNull(column.blockedUntil), lte(column.blockedUntil, now)),
    );
    return yield* query("rateLimit.purgeExpired", (db) =>
      db.deleteFrom(table).where(
        // With a limit, the outer predicate rechecks expiry: a counter an
        // increment reopened after the subquery picked its key survives.
        limit === undefined
          ? spent
          : and(
              spent,
              inArray(
                column.key,
                db.select({ key: column.key }).from(table).where(spent).limit(limit),
              ),
            ),
      ),
    ).pipe(Effect.asVoid);
  });
