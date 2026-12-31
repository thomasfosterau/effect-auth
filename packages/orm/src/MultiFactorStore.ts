/** `MultiFactorStore` over effect-orm: one TOTP enrolment per user, moved by compare-and-sets. */

import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, eq, isNull, lt, or } from "@thomasfosterau/effect-orm";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { landed, presentKeys, queryRunner, routed, rowsAs, writeOptional } from "./internal.ts";

/** What the store takes. */
export interface MultiFactorTables {
  readonly multiFactor: CoreTables["multiFactor"];
}

interface MultiFactorRow {
  readonly userId: string;
  readonly secret: string;
  readonly backupCodes: ReadonlyArray<string>;
  readonly verified: boolean;
  readonly createdAt: DateTime.Utc;
  readonly lastUsedCounter: Option.Option<number>;
}

/** How many times `useBackupCode` re-reads after losing its compare-and-set to a concurrent change. */
const backupCodeRetries = 8;

/** `MultiFactorStore` over `tables`. */
export const make = (
  tables: MultiFactorTables,
): Effect.Effect<typeof Auth.MultiFactor.MultiFactorStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const table = tables.multiFactor;
    const column = {
      userId: table.userId,
      secret: table.secret,
      backupCodes: table.backupCodes,
      verified: table.verified,
      createdAt: table.createdAt,
      lastUsedCounter: table.lastUsedCounter,
    };
    const verifiedOf = (userId: string) => and(eq(table.userId, userId), eq(table.verified, true));
    const compareAndSet = (
      label: string,
      // oxlint-disable-next-line effect/no-unsafe-dictionary-type -- column values, which effect-orm encodes
      set: Record<string, unknown>,
      where: ReturnType<typeof and>,
    ) =>
      query(label, (db) =>
        db.update(table).set(set).where(where).returning({ userId: table.userId }),
      ).pipe(Effect.map(landed));

    return {
      get: (userId) =>
        query("multiFactor.get", (db) =>
          read(db.select(column).from(table).where(eq(table.userId, userId)).limit(1)).asEffect(),
        ).pipe(
          Effect.map((rows) =>
            Option.map(
              Array.head(rowsAs<MultiFactorRow>()(rows)),
              ({ lastUsedCounter, ...row }) => ({
                ...row,
                ...presentKeys({ lastUsedCounter }),
              }),
            ),
          ),
        ),
      upsert: (record) => {
        const values = {
          secret: record.secret,
          backupCodes: record.backupCodes,
          verified: record.verified,
          createdAt: record.createdAt,
          lastUsedCounter: writeOptional(record.lastUsedCounter),
        };
        return query("multiFactor.upsert", (db) =>
          db
            .insert(table)
            .values({ userId: record.userId, ...values })
            .onConflictDoUpdate({ target: table.userId, set: values }),
        ).pipe(Effect.as(record));
      },
      delete: (userId) =>
        query("multiFactor.delete", (db) =>
          db.deleteFrom(table).where(eq(table.userId, userId)),
        ).pipe(Effect.asVoid),
      // The counter moves only forward, on a verified enrolment that exists.
      useTotpCounter: (userId, counter) =>
        compareAndSet(
          "multiFactor.useTotpCounter",
          { lastUsedCounter: counter },
          and(
            verifiedOf(userId),
            or(isNull(table.lastUsedCounter), lt(table.lastUsedCounter, counter)),
          ),
        ),
      // A compare-and-set on the stored list: a concurrent spend moves it,
      // and the read is retried while the code is still there.
      useBackupCode: (userId, codeHash) => {
        const attempt = (left: number): Effect.Effect<boolean, Auth.Errors.AuthError> =>
          query("multiFactor.useBackupCode", (db) =>
            db
              .select({ backupCodes: table.backupCodes })
              .from(table)
              .where(verifiedOf(userId))
              .limit(1)
              .primary()
              .asEffect(),
          ).pipe(
            Effect.flatMap((rows) => {
              const current = Array.head(
                rowsAs<{ readonly backupCodes: ReadonlyArray<string> }>()(rows),
              );
              if (Option.isNone(current) || !current.value.backupCodes.includes(codeHash)) {
                return Effect.succeed(false);
              }
              const stored = current.value.backupCodes;
              return compareAndSet(
                "multiFactor.useBackupCode",
                { backupCodes: stored.filter((code) => code !== codeHash) },
                and(verifiedOf(userId), eq(table.backupCodes, stored)),
              ).pipe(
                Effect.flatMap((spent) =>
                  spent
                    ? Effect.succeed(true)
                    : left > 0
                      ? attempt(left - 1)
                      : Effect.fail(
                          new Auth.Errors.AuthError({
                            message: "multiFactor.useBackupCode contended",
                          }),
                        ),
                ),
              );
            }),
          );
        return attempt(backupCodeRetries);
      },
      // Only the unverified enrolment the code was checked against.
      confirm: (userId, secret, counter) =>
        compareAndSet(
          "multiFactor.confirm",
          { verified: true, lastUsedCounter: counter },
          and(eq(table.userId, userId), eq(table.verified, false), eq(table.secret, secret)),
        ),
      replaceBackupCodes: (userId, codeHashes) =>
        compareAndSet(
          "multiFactor.replaceBackupCodes",
          { backupCodes: codeHashes },
          verifiedOf(userId),
        ),
      // On the sealed value the service opened.
      resealSecret: (userId, expected, secret) =>
        compareAndSet(
          "multiFactor.resealSecret",
          { secret },
          and(verifiedOf(userId), eq(table.secret, expected)),
        ),
    };
  });

/** `MultiFactorStore` as a layer. */
export const layer = (
  tables: MultiFactorTables,
): Layer.Layer<Auth.MultiFactor.MultiFactorStore, never, OrmDatabase> =>
  Layer.effect(Auth.MultiFactor.MultiFactorStore, make(tables));
