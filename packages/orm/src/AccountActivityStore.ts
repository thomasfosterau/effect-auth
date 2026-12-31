/**
 * `AccountActivityStore` over effect-orm: each user's last interactive sign-in,
 * read beside the users table for the idle sweep.
 */

import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as HashMap from "effect/HashMap";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Auth from "@thomasfosterau/effect-auth";
import { asc, eq, gt, inArray, sql } from "@thomasfosterau/effect-orm";
import { resolveSchema, type SchemaInput } from "./Columns.ts";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { queryRunner, routed, rowsAs } from "./internal.ts";

/** What the store takes: the activity table, and the users mapping it reads beside. */
export interface AccountActivityTables {
  readonly accountActivity: CoreTables["accountActivity"];
  readonly users: SchemaInput;
}

interface UserRow {
  readonly id: string;
  readonly createdAt: DateTime.Utc;
}

interface ActivityRow {
  readonly userId: string;
  readonly lastSignInAt: DateTime.Utc;
}

/** `AccountActivityStore` over `tables`. */
export const make = (
  tables: AccountActivityTables,
): Effect.Effect<
  typeof Auth.AccountActivityStore.AccountActivityStore.Service,
  never,
  OrmDatabase
> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const table = tables.accountActivity;
    const users = resolveSchema(tables.users).users;

    return {
      // A delayed write never moves the instant back.
      recordSignIn: (userId, lastSignInAt) =>
        query("accountActivity.recordSignIn", (db) =>
          db
            .insert(table)
            .values({ userId, lastSignInAt })
            .onConflictDoUpdate({
              target: table.userId,
              set: {
                lastSignInAt: sql`CASE WHEN excluded.last_sign_in_at > ${table.lastSignInAt} THEN excluded.last_sign_in_at ELSE ${table.lastSignInAt} END`,
              },
            }),
        ).pipe(Effect.asVoid),

      lastSignIn: (userId) =>
        query("accountActivity.lastSignIn", (db) =>
          read(
            db
              .select({ lastSignInAt: table.lastSignInAt })
              .from(table)
              .where(eq(table.userId, userId))
              .limit(1),
          ).asEffect(),
        ).pipe(
          Effect.map((rows) =>
            Option.map(
              Array.head(rowsAs<{ readonly lastSignInAt: DateTime.Utc }>()(rows)),
              (row) => row.lastSignInAt,
            ),
          ),
        ),

      // A page of users, then their activity rows, until `limit` idle users
      // are found: the two tables may live apart (the users mapping may name an
      // application's own table), so this never joins them.
      listIdle: ({ before, after, limit }) => {
        const page = (
          from: string,
          found: ReadonlyArray<Auth.AccountActivityStore.IdleAccount>,
        ): Effect.Effect<
          ReadonlyArray<Auth.AccountActivityStore.IdleAccount>,
          Auth.Errors.AuthError
        > =>
          Effect.gen(function* () {
            const batch = rowsAs<UserRow>()(
              yield* query("accountActivity.listIdle", (db) =>
                read(
                  db
                    .select({ id: users.columns.id, createdAt: users.columns.createdAt })
                    .from(users.table)
                    .where(gt(users.columns.id, from))
                    .orderBy(asc(users.columns.id))
                    .limit(limit),
                ).asEffect(),
              ),
            );
            const last = Array.last(batch);
            if (Option.isNone(last)) return found;
            const seen = rowsAs<ActivityRow>()(
              yield* query("accountActivity.listIdle", (db) =>
                read(
                  db
                    .select({ userId: table.userId, lastSignInAt: table.lastSignInAt })
                    .from(table)
                    .where(
                      inArray(
                        table.userId,
                        batch.map((user) => user.id),
                      ),
                    ),
                ).asEffect(),
              ),
            );

            const lastSignIn = HashMap.fromIterable(
              seen.map((row) => [row.userId, row.lastSignInAt] as const),
            );
            const idle = Array.filterMap(batch, (user) => {
              const lastSignInAt = HashMap.get(lastSignIn, user.id);
              return DateTime.isLessThan(
                Option.getOrElse(lastSignInAt, () => user.createdAt),
                before,
              )
                ? Result.succeed({ userId: user.id, lastSignInAt })
                : Result.failVoid;
            });
            const all = Array.appendAll(found, idle);
            return all.length >= limit || batch.length < limit
              ? Array.take(all, limit)
              : yield* page(last.value.id, all);
          });
        return page(after ?? "", []);
      },

      deleteByUserId: (userId) =>
        query("accountActivity.deleteByUserId", (db) =>
          db.deleteFrom(table).where(eq(table.userId, userId)),
        ).pipe(Effect.asVoid),
    };
  });

/** `AccountActivityStore` as a layer. */
export const layer = (
  tables: AccountActivityTables,
): Layer.Layer<Auth.AccountActivityStore.AccountActivityStore, never, OrmDatabase> =>
  Layer.effect(Auth.AccountActivityStore.AccountActivityStore, make(tables));
