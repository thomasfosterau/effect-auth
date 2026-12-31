/**
 * Drizzle `AuditStore` for the tamper-evident audit trail, over a dialect's
 * {@link Tables}. It only inserts and selects: grant the application's role
 * nothing else on the two tables. An append of a taken sequence writes nothing
 * (`ON CONFLICT DO NOTHING` on PostgreSQL and SQLite; on MySQL the insert fails
 * and the store reads the sequence back), so of concurrent appends one lands.
 */

import { asc, desc, eq, gt } from "drizzle-orm";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Result from "effect/Result";
import * as Auth from "@thomasfosterau/effect-auth";
import { DrizzleDatabase } from "./Database.ts";
import { affectedRows, queryRunner } from "./internal.ts";
import { tables as defaultTables } from "./PgSchema.ts";
import type { Tables } from "./Schema.ts";

type AuditRecord = Auth.AuditLog.AuditRecord;
type AuditCheckpoint = Auth.AuditLog.AuditCheckpoint;

const instant = (millis: number): Date => DateTime.toDateUtc(DateTime.makeUnsafe(millis));

const toRecord = (row: {
  readonly sequence: number;
  readonly occurredAt: Date;
  readonly event: string;
  readonly level: Auth.AuditLog.AuditLevel;
  readonly fields: Auth.AuditLog.AuditFields;
  readonly previousDigest: string;
  readonly digest: string;
}): AuditRecord => ({ ...row, occurredAt: row.occurredAt.getTime() });

const toCheckpoint = (row: {
  readonly sequence: number;
  readonly digest: string;
  readonly signedAt: Date;
  readonly keyId: string;
  readonly signature: string;
}): AuditCheckpoint => ({ ...row, signedAt: row.signedAt.getTime() });

const recordValues = (record: AuditRecord) => ({
  ...record,
  occurredAt: instant(record.occurredAt),
});

/** Build an `AuditStore` over the ambient {@link DrizzleDatabase}. */
export const make = (
  tables: Tables = defaultTables,
): Effect.Effect<typeof Auth.AuditLog.AuditStore.Service, never, DrizzleDatabase> =>
  Effect.map(DrizzleDatabase, (handle) => {
    const query = queryRunner(handle);
    const records = tables.auditRecords;
    const checkpoints = tables.auditCheckpoints;
    const recordColumns = {
      sequence: records.sequence,
      occurredAt: records.occurredAt,
      event: records.event,
      level: records.level,
      fields: records.fields,
      previousDigest: records.previousDigest,
      digest: records.digest,
    };
    const checkpointColumns = {
      sequence: checkpoints.sequence,
      digest: checkpoints.digest,
      signedAt: checkpoints.signedAt,
      keyId: checkpoints.keyId,
      signature: checkpoints.signature,
    };

    /** Whether a record holds `sequence`, for MySQL's failed insert. */
    const taken = (sequence: number) =>
      query("audit.append", (db) =>
        db
          .select({ sequence: records.sequence })
          .from(records)
          .where(eq(records.sequence, sequence))
          .limit(1)
          .execute(),
      ).pipe(Effect.map(Array.isReadonlyArrayNonEmpty));

    return {
      append: (record) =>
        Effect.flatMap(
          query("audit.append", (db) => {
            const insert = db.insert(records).values(recordValues(record));
            return (insert.onConflictDoNothing?.() ?? insert).execute();
          }).pipe(Effect.result),
          Result.match({
            onSuccess: (written) =>
              Effect.map(
                affectedRows("audit.append", Effect.succeed(written)),
                (count) => count > 0,
              ),
            onFailure: (error) =>
              Effect.flatMap(taken(record.sequence), (isTaken) =>
                isTaken ? Effect.succeed(false) : Effect.fail(error),
              ),
          }),
        ),
      head: query("audit.head", (db) =>
        db.select(recordColumns).from(records).orderBy(desc(records.sequence)).limit(1).execute(),
      ).pipe(Effect.map((rows) => Option.map(Array.head(rows), toRecord))),
      records: (after, limit) =>
        query("audit.records", (db) =>
          db
            .select(recordColumns)
            .from(records)
            .where(gt(records.sequence, after))
            .orderBy(asc(records.sequence))
            .limit(limit)
            .execute(),
        ).pipe(Effect.map(Array.map(toRecord))),
      appendCheckpoint: (checkpoint) =>
        query("audit.appendCheckpoint", (db) => {
          const insert = db
            .insert(checkpoints)
            .values({ ...checkpoint, signedAt: instant(checkpoint.signedAt) });
          return (insert.onConflictDoNothing?.() ?? insert).execute();
        }).pipe(
          Effect.asVoid,
          // MySQL: a checkpoint for an anchored sequence is the no-op the contract asks for.
          Effect.catch((error) =>
            query("audit.appendCheckpoint", (db) =>
              db
                .select({ sequence: checkpoints.sequence })
                .from(checkpoints)
                .where(eq(checkpoints.sequence, checkpoint.sequence))
                .limit(1)
                .execute(),
            ).pipe(
              Effect.flatMap((rows) =>
                Array.isReadonlyArrayNonEmpty(rows) ? Effect.void : Effect.fail(error),
              ),
            ),
          ),
        ),
      checkpoints: (after, limit) =>
        query("audit.checkpoints", (db) =>
          db
            .select(checkpointColumns)
            .from(checkpoints)
            .where(gt(checkpoints.sequence, after))
            .orderBy(asc(checkpoints.sequence))
            .limit(limit)
            .execute(),
        ).pipe(Effect.map(Array.map(toCheckpoint))),
    } satisfies typeof Auth.AuditLog.AuditStore.Service;
  });

/** `Auth.AuditLog.AuditStore` over a dialect's tables; requires {@link DrizzleDatabase}. */
export const layer = (
  tables: Tables = defaultTables,
): Layer.Layer<Auth.AuditLog.AuditStore, never, DrizzleDatabase> =>
  Layer.effect(Auth.AuditLog.AuditStore, make(tables));
