/**
 * `AuditStore` over effect-orm. It only inserts and reads: grant the
 * application's role `INSERT` and `SELECT` on both tables and nothing else.
 * An append whose sequence is taken writes nothing, so of two writers racing
 * for one sequence exactly one lands.
 */

import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Auth from "@thomasfosterau/effect-auth";
import { asc, desc, gt } from "@thomasfosterau/effect-orm";
import type { CoreTables } from "./CoreTables.ts";
import { OrmDatabase } from "./Database.ts";
import { landed, queryRunner, rowsAs } from "./internal.ts";

/** What the store takes. */
export interface AuditTables {
  readonly auditRecords: CoreTables["auditRecords"];
  readonly auditCheckpoints: CoreTables["auditCheckpoints"];
}

type AuditRecord = Auth.AuditLog.AuditRecord;
type AuditCheckpoint = Auth.AuditLog.AuditCheckpoint;

const instant = (millis: number): DateTime.Utc => DateTime.makeUnsafe(millis);

const toRecord = (
  row: Omit<AuditRecord, "occurredAt"> & { readonly occurredAt: DateTime.Utc },
) => ({
  ...row,
  occurredAt: DateTime.toEpochMillis(row.occurredAt),
});

const toCheckpoint = (
  row: Omit<AuditCheckpoint, "signedAt"> & { readonly signedAt: DateTime.Utc },
): AuditCheckpoint => ({ ...row, signedAt: DateTime.toEpochMillis(row.signedAt) });

const asRecords = (rows: ReadonlyArray<unknown>): ReadonlyArray<AuditRecord> =>
  rowsAs<Parameters<typeof toRecord>[0]>()(rows).map(toRecord);

/** `AuditStore` over `tables`. Every read is on the primary: a chain is extended from its head. */
export const make = (
  tables: AuditTables,
): Effect.Effect<typeof Auth.AuditLog.AuditStore.Service, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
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

    return {
      append: (record) =>
        query("audit.append", (db) =>
          db
            .insert(records)
            .values({ ...record, occurredAt: instant(record.occurredAt) })
            .onConflictDoNothing({ target: records.sequence })
            .returning({ sequence: records.sequence }),
        ).pipe(Effect.map(landed)),
      head: query("audit.head", (db) =>
        db
          .select(recordColumns)
          .from(records)
          .orderBy(desc(records.sequence))
          .limit(1)
          .primary()
          .asEffect(),
      ).pipe(Effect.map((rows) => Array.head(asRecords(rows)))),
      records: (after, limit) =>
        query("audit.records", (db) =>
          db
            .select(recordColumns)
            .from(records)
            .where(gt(records.sequence, after))
            .orderBy(asc(records.sequence))
            .limit(limit)
            .primary()
            .asEffect(),
        ).pipe(Effect.map(asRecords)),
      appendCheckpoint: (checkpoint) =>
        query("audit.appendCheckpoint", (db) =>
          db
            .insert(checkpoints)
            .values({ ...checkpoint, signedAt: instant(checkpoint.signedAt) })
            .onConflictDoNothing({ target: checkpoints.sequence }),
        ).pipe(Effect.asVoid),
      checkpoints: (after, limit) =>
        query("audit.checkpoints", (db) =>
          db
            .select(checkpointColumns)
            .from(checkpoints)
            .where(gt(checkpoints.sequence, after))
            .orderBy(asc(checkpoints.sequence))
            .limit(limit)
            .primary()
            .asEffect(),
        ).pipe(
          Effect.map((rows) =>
            rowsAs<Parameters<typeof toCheckpoint>[0]>()(rows).map(toCheckpoint),
          ),
        ),
    };
  });

/** `AuditStore` as a layer. */
export const layer = (
  tables: AuditTables,
): Layer.Layer<Auth.AuditLog.AuditStore, never, OrmDatabase> =>
  Layer.effect(Auth.AuditLog.AuditStore, make(tables));
