/** `AccountLockoutStore` over effect-orm: one row per lockout key, moved by one upsert. */

import * as Arr from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "../../index.ts";
import { eq, sql } from "@thomasfosterau/effect-orm";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { presentKeys, queryRunner, rowsAs } from "./internal.ts";

/** What the store takes. */
export interface AccountLockoutTables {
  readonly accountLockouts: CoreTables["accountLockouts"];
}

interface LockoutRow {
  readonly failures: number;
  readonly lockedUntil: number | null;
}

const first = (rows: ReadonlyArray<unknown>) =>
  Option.map(Arr.head(rowsAs<LockoutRow>()(rows)), (row) => presentKeys(row));

/** `AccountLockoutStore` over `tables`. */
export const make = (
  tables: AccountLockoutTables,
): Effect.Effect<typeof Auth.Plugins.AccountLockoutStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const table = tables.accountLockouts;
    const column = { failures: table.failures, lockedUntil: table.lockedUntil };

    return {
      // Lockouts read their own writes, so the read goes to the primary.
      get: (key) =>
        query("accountLockout.get", (db) =>
          db.select(column).from(table).where(eq(table.key, key)).limit(1).primary().asEffect(),
        ).pipe(Effect.map(first)),

      // The whole transition is one statement, so concurrent attempts never
      // lose a count: an active lock comes back unchanged, an ended one (or a
      // missing row) starts again at 1, anything else counts one more, and
      // reaching the threshold locks.
      registerAttempt: (key, { maxAttempts, lockoutDurationMs, now }) => {
        const lockedUntil = now + lockoutDurationMs;
        const locked = sql`${table.lockedUntil} IS NOT NULL AND ${table.lockedUntil} > ${now}`;
        const next = sql`CASE WHEN ${table.lockedUntil} IS NOT NULL AND ${table.lockedUntil} <= ${now} THEN 1 ELSE ${table.failures} + 1 END`;
        return query("accountLockout.registerAttempt", (db) =>
          db
            .insert(table)
            .values({
              key,
              failures: 1,
              lockedUntil: 1 >= maxAttempts ? lockedUntil : null,
              lastAttemptAt: now,
            })
            .onConflictDoUpdate({
              target: table.key,
              set: {
                failures: sql`CASE WHEN ${locked} THEN ${table.failures} ELSE ${next} END`,
                lockedUntil: sql`CASE WHEN ${locked} THEN ${table.lockedUntil} WHEN ${next} >= ${maxAttempts} THEN ${lockedUntil} ELSE NULL END`,
                lastAttemptAt: now,
              },
            })
            .returning(column),
        ).pipe(
          Effect.flatMap((rows) =>
            Option.match(first(rows), {
              onNone: () =>
                Effect.fail(
                  new Auth.Errors.AuthError({
                    message: "accountLockout.registerAttempt returned no row",
                  }),
                ),
              onSome: Effect.succeed,
            }),
          ),
        );
      },

      delete: (key) =>
        query("accountLockout.delete", (db) => db.deleteFrom(table).where(eq(table.key, key))).pipe(
          Effect.asVoid,
        ),
    };
  });

/** `AccountLockoutStore` as a layer. */
export const layer = (
  tables: AccountLockoutTables,
): Layer.Layer<Auth.Plugins.AccountLockoutStore, never, OrmDatabase> =>
  Layer.effect(Auth.Plugins.AccountLockoutStore, make(tables));
