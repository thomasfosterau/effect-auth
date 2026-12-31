/**
 * Drizzle `AccountActivityStore`, each user's last sign-in for the idle-account
 * sweep, over a dialect's {@link Tables}. `recordSignIn` is one upsert whose
 * update keeps the later instant; `listIdle` pages the users table by id.
 */

import { and, asc, eq, gt, inArray, lt, notInArray, or, sql } from "drizzle-orm";
import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as HashMap from "effect/HashMap";
import * as Layer from "effect/Layer";
import * as Auth from "@thomasfosterau/effect-auth";
import { type DrizzleInsertValues, type DrizzleResult, DrizzleDatabase } from "./Database.ts";
import { fromColumn, queryRunner, toColumn } from "./internal.ts";
import { tables as defaultTables } from "./PgSchema.ts";
import type { Tables } from "./Schema.ts";

/** Insert the row, or keep the later of the stored and the new instant. */
const keepLater = (
  insert: DrizzleInsertValues,
  target: Tables["accountActivity"],
  at: Date,
): DrizzleResult<unknown> => {
  // The `CASE` reads the stored row's column; `sql.param` encodes the instant
  // as the column does (a `timestamp`, or epoch milliseconds on SQLite).
  const later = sql.param(at, target.lastSignInAt);
  const set = {
    lastSignInAt: sql`case when ${target.lastSignInAt} < ${later} then ${later} else ${target.lastSignInAt} end`,
  };
  return insert.onConflictDoUpdate === undefined
    ? (insert.onDuplicateKeyUpdate?.({ set }) ?? insert).execute()
    : insert.onConflictDoUpdate({ target: target.userId, set }).execute();
};

/** Build an `AccountActivityStore` over the ambient {@link DrizzleDatabase}. */
export const make = (
  tables: Tables = defaultTables,
): Effect.Effect<
  typeof Auth.AccountActivityStore.AccountActivityStore.Service,
  never,
  DrizzleDatabase
> =>
  Effect.map(DrizzleDatabase, (handle) => {
    const query = queryRunner(handle);
    const activity = tables.accountActivity;
    const users = tables.users;

    const listIdle = ({ before, after, limit }: Auth.AccountActivityStore.IdleAccountQuery) =>
      Effect.gen(function* () {
        // Idle: a recorded sign-in before the cut-off, or none recorded and a
        // creation before it. Two subqueries rather than a join, which the
        // query-builder fragment the stores share does not have.
        const page = yield* query("accountActivity.listIdle", (db) =>
          db
            .select({ id: users.id })
            .from(users)
            .where(
              and(
                gt(users.id, after ?? ""),
                or(
                  inArray(
                    users.id,
                    sql`(select ${activity.userId} from ${activity} where ${lt(activity.lastSignInAt, toColumn(before))})`,
                  ),
                  and(
                    lt(users.createdAt, toColumn(before)),
                    notInArray(users.id, sql`(select ${activity.userId} from ${activity})`),
                  ),
                ),
              ),
            )
            .orderBy(asc(users.id))
            .limit(limit)
            .execute(),
        );
        const ids = page.map((row) => row.id);
        const signIns = Array.isReadonlyArrayNonEmpty(ids)
          ? yield* query("accountActivity.listIdle.signIns", (db) =>
              db
                .select({ userId: activity.userId, lastSignInAt: activity.lastSignInAt })
                .from(activity)
                .where(inArray(activity.userId, ids))
                .execute(),
            )
          : [];

        const byUser = HashMap.fromIterable(
          signIns.map((row) => [row.userId, fromColumn(row.lastSignInAt)] as const),
        );
        return ids.map((userId) => ({ userId, lastSignInAt: HashMap.get(byUser, userId) }));
      });

    return {
      recordSignIn: (userId, instant) => {
        const at = toColumn(instant);
        return query("accountActivity.recordSignIn", (db) =>
          keepLater(db.insert(activity).values({ userId, lastSignInAt: at }), activity, at),
        ).pipe(Effect.asVoid);
      },

      lastSignIn: (userId) =>
        query("accountActivity.lastSignIn", (db) =>
          db
            .select({ lastSignInAt: activity.lastSignInAt })
            .from(activity)
            .where(eq(activity.userId, userId))
            .limit(1)
            .execute(),
        ).pipe(Effect.map((rows) => Array.head(rows.map((row) => fromColumn(row.lastSignInAt))))),

      listIdle,

      deleteByUserId: (userId) =>
        query("accountActivity.deleteByUserId", (db) =>
          db.delete(activity).where(eq(activity.userId, userId)).execute(),
        ).pipe(Effect.asVoid),
    } satisfies typeof Auth.AccountActivityStore.AccountActivityStore.Service;
  });

/**
 * `AccountActivityStore` backed by drizzle, on top of {@link DrizzleDatabase}.
 * Provide it beside the session and user stores: `SessionService` records
 * each interactive sign-in through it, `AccountHygiene` sweeps idle accounts
 * with it, and deleting a user deletes the user's row.
 */
export const layer = (
  tables: Tables = defaultTables,
): Layer.Layer<Auth.AccountActivityStore.AccountActivityStore, never, DrizzleDatabase> =>
  Layer.effect(Auth.AccountActivityStore.AccountActivityStore, make(tables));
