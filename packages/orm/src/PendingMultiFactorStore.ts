/**
 * `PendingMultiFactorStore` over effect-orm: a second-factor challenge and its
 * failed-attempt count in one row, so spending it takes the count with it.
 */

import * as Array from "effect/Array";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import { eq, sql } from "@thomasfosterau/effect-orm";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { queryRunner, routed, rowsAs } from "./internal.ts";

/** What the store takes. */
export interface PendingMultiFactorTables {
  readonly pendingMultiFactor: CoreTables["pendingMultiFactor"];
}

const first = (rows: ReadonlyArray<unknown>) =>
  Array.head(rowsAs<Auth.MultiFactor.PendingMultiFactor>()(rows));

/** `PendingMultiFactorStore` over `tables`. */
export const make = (
  tables: PendingMultiFactorTables,
): Effect.Effect<typeof Auth.MultiFactor.PendingMultiFactorStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const table = tables.pendingMultiFactor;
    const column = {
      token: table.token,
      userId: table.userId,
      expiresAt: table.expiresAt,
      createdAt: table.createdAt,
    };

    return {
      create: (pending) =>
        query("pendingMultiFactor.create", (db) =>
          db.insert(table).values({ ...pending, attempts: 0 }),
        ).pipe(Effect.as(pending)),
      get: (token) =>
        query("pendingMultiFactor.get", (db) =>
          read(db.select(column).from(table).where(eq(table.token, token)).limit(1)).asEffect(),
        ).pipe(Effect.map(first)),
      // Counts only a challenge that exists, in place.
      recordFailedAttempt: (token) =>
        query("pendingMultiFactor.recordFailedAttempt", (db) =>
          db
            .update(table)
            .set({ attempts: sql`${table.attempts} + 1` })
            .where(eq(table.token, token))
            .returning({ attempts: table.attempts }),
        ).pipe(
          Effect.flatMap((rows) =>
            Option.match(Array.head(rowsAs<{ readonly attempts: number }>()(rows)), {
              onNone: () =>
                Effect.fail(
                  new Auth.Errors.AuthError({
                    message: "Pending multi-factor challenge not found",
                  }),
                ),
              onSome: (row) => Effect.succeed(row.attempts),
            }),
          ),
        ),
      consume: (token) =>
        query("pendingMultiFactor.consume", (db) =>
          db.deleteFrom(table).where(eq(table.token, token)).returning(column),
        ).pipe(Effect.map(first)),
      deleteByUserId: (userId) =>
        query("pendingMultiFactor.deleteByUserId", (db) =>
          db.deleteFrom(table).where(eq(table.userId, userId)),
        ).pipe(Effect.asVoid),
      delete: (token) =>
        query("pendingMultiFactor.delete", (db) =>
          db.deleteFrom(table).where(eq(table.token, token)),
        ).pipe(Effect.asVoid),
    };
  });

/** `PendingMultiFactorStore` as a layer. */
export const layer = (
  tables: PendingMultiFactorTables,
): Layer.Layer<Auth.MultiFactor.PendingMultiFactorStore, never, OrmDatabase> =>
  Layer.effect(Auth.MultiFactor.PendingMultiFactorStore, make(tables));
