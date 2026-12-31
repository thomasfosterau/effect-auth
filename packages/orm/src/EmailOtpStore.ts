/**
 * `EmailOtpStore` over effect-orm: one code per address and purpose, and the
 * address's failure budget beside it.
 */

import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, eq, sql } from "@thomasfosterau/effect-orm";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { queryRunner, routed, rowsAs } from "./internal.ts";

/** What the store takes. */
export interface EmailOtpTables {
  readonly emailOtps: CoreTables["emailOtps"];
  readonly emailOtpFailures: CoreTables["emailOtpFailures"];
}

const firstRecord = (rows: ReadonlyArray<unknown>) =>
  Array.head(rowsAs<Auth.Email.EmailOtpRecord>()(rows));

interface FailuresRow {
  readonly failures: number;
  readonly lastFailureAt: DateTime.Utc;
}

const toFailures = (row: FailuresRow): Auth.Types.OtpFailures => ({
  count: row.failures,
  lastFailureAt: row.lastFailureAt,
});

/** `EmailOtpStore` over `tables`. */
export const make = (
  tables: EmailOtpTables,
): Effect.Effect<typeof Auth.Email.EmailOtpStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const codes = tables.emailOtps;
    const failures = tables.emailOtpFailures;
    const column = {
      email: codes.email,
      purpose: codes.purpose,
      otpHash: codes.otpHash,
      attempts: codes.attempts,
      createdAt: codes.createdAt,
      expiresAt: codes.expiresAt,
    };
    const code = (email: string, purpose: string) =>
      and(eq(codes.email, email), eq(codes.purpose, purpose));
    const budget = (email: string, purpose: string) =>
      and(eq(failures.email, email), eq(failures.purpose, purpose));
    const failureColumns = { failures: failures.failures, lastFailureAt: failures.lastFailureAt };

    return {
      // One statement: a new code replaces the address's last one whole.
      upsert: (record) => {
        const values = {
          otpHash: record.otpHash,
          attempts: record.attempts,
          createdAt: record.createdAt,
          expiresAt: record.expiresAt,
        };
        return query("emailOtp.upsert", (db) =>
          db
            .insert(codes)
            .values({ email: record.email, purpose: record.purpose, ...values })
            .onConflictDoUpdate({ target: [codes.email, codes.purpose], set: values }),
        ).pipe(Effect.as(record));
      },
      get: (email, purpose) =>
        query("emailOtp.get", (db) =>
          read(db.select(column).from(codes).where(code(email, purpose)).limit(1)).asEffect(),
        ).pipe(Effect.map(firstRecord)),
      delete: (email, purpose) =>
        query("emailOtp.delete", (db) => db.deleteFrom(codes).where(code(email, purpose))).pipe(
          Effect.asVoid,
        ),
      consume: (email, purpose) =>
        query("emailOtp.consume", (db) =>
          db.deleteFrom(codes).where(code(email, purpose)).returning(column),
        ).pipe(Effect.map(firstRecord)),
      // No row: another request consumed or exhausted the code.
      incrementAttempts: (email, purpose) =>
        query("emailOtp.incrementAttempts", (db) =>
          db
            .update(codes)
            .set({ attempts: sql`${codes.attempts} + 1` })
            .where(code(email, purpose))
            .returning({ attempts: codes.attempts }),
        ).pipe(
          Effect.map((rows) =>
            Option.map(
              Array.head(rowsAs<{ readonly attempts: number }>()(rows)),
              (row) => row.attempts,
            ),
          ),
        ),
      getFailures: (email, purpose) =>
        query("emailOtp.getFailures", (db) =>
          db
            .select(failureColumns)
            .from(failures)
            .where(budget(email, purpose))
            .limit(1)
            .primary()
            .asEffect(),
        ).pipe(
          Effect.map((rows) => Option.map(Array.head(rowsAs<FailuresRow>()(rows)), toFailures)),
        ),
      // One upsert: concurrent wrong codes are all counted.
      recordFailure: (email, purpose, lastFailureAt) =>
        query("emailOtp.recordFailure", (db) =>
          db
            .insert(failures)
            .values({ email, purpose, failures: 1, lastFailureAt })
            .onConflictDoUpdate({
              target: [failures.email, failures.purpose],
              set: { failures: sql`${failures.failures} + 1`, lastFailureAt },
            })
            .returning(failureColumns),
        ).pipe(
          Effect.flatMap((rows) =>
            Option.match(Array.head(rowsAs<FailuresRow>()(rows)), {
              onNone: () =>
                Effect.fail(
                  new Auth.Errors.AuthError({ message: "OTP failure count not returned" }),
                ),
              onSome: (row) => Effect.succeed(toFailures(row)),
            }),
          ),
        ),
      clearFailures: (email, purpose) =>
        query("emailOtp.clearFailures", (db) =>
          db.deleteFrom(failures).where(budget(email, purpose)),
        ).pipe(Effect.asVoid),
    };
  });

/** `EmailOtpStore` as a layer. */
export const layer = (
  tables: EmailOtpTables,
): Layer.Layer<Auth.Email.EmailOtpStore, never, OrmDatabase> =>
  Layer.effect(Auth.Email.EmailOtpStore, make(tables));
