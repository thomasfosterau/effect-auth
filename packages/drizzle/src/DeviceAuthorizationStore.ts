/**
 * Drizzle `DeviceAuthorizationStore` for RFC 8628 requests, over a dialect's
 * {@link Tables} or a table mapped with `defineDeviceAuthorizationTable`. No
 * `RETURNING`: `settle` and `claimApproval` read the row, then make one
 * conditional write, and return the row only when the driver reports it hit.
 */

import { and, eq, gte } from "drizzle-orm";
import * as Array from "effect/Array";
import * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import {
  type DeviceAuthorizationColumns,
  type DeviceAuthorizationTableInput,
  resolveDeviceAuthorizationTable,
  writeValues,
} from "./Columns.ts";
import { type DrizzleSelected, DrizzleDatabase } from "./Database.ts";
import { affectedRows, queryRunner } from "./internal.ts";
import { tables as defaultTables } from "./PgSchema.ts";

type Record = Auth.DeviceAuthorization.DeviceAuthorizationRecord;

/** What a read projects, under the store's own field names. */
type Row = DrizzleSelected<DeviceAuthorizationColumns>;

const toRecord = (row: Row): Record => ({
  deviceCode: row.deviceCode,
  userCode: row.userCode,
  clientId: row.clientId,
  scopes: row.scopes,
  status: row.status,
  ...(row.userId !== null && { userId: row.userId }),
  createdAt: DateTime.fromDateUnsafe(row.createdAt),
  expiresAt: DateTime.fromDateUnsafe(row.expiresAt),
  lastPolledAt: DateTime.fromDateUnsafe(row.lastPolledAt),
  interval: row.interval,
});

/** Build a `DeviceAuthorizationStore` over the ambient {@link DrizzleDatabase}. */
export const make = (
  tables: DeviceAuthorizationTableInput = defaultTables,
): Effect.Effect<
  typeof Auth.DeviceAuthorization.DeviceAuthorizationStore.Service,
  never,
  DrizzleDatabase
> =>
  Effect.map(DrizzleDatabase, (handle) => {
    const query = queryRunner(handle);
    const schema = resolveDeviceAuthorizationTable(tables);
    const table = schema.table;
    const column = schema.columns;
    const byDeviceCode = (deviceCode: string) => eq(column.deviceCode, deviceCode);
    const byUserCode = (userCode: string) => eq(column.userCode, userCode);

    const readBy = (label: string, where: ReturnType<typeof byDeviceCode>) =>
      query(`deviceAuthorization.${label}`, (db) =>
        db.select(column).from(table).where(where).limit(1).execute(),
      ).pipe(Effect.map((rows) => Option.map(Array.head(rows), toRecord)));

    /** Run a conditional write and report whether it hit a row. */
    const hit = (label: string, write: Parameters<typeof query>[1]) =>
      Effect.map(
        affectedRows(`deviceAuthorization.${label}`, query(`deviceAuthorization.${label}`, write)),
        (count) => count > 0,
      );

    return {
      create: (record) =>
        query("deviceAuthorization.create", (db) =>
          db
            .insert(table)
            .values(
              writeValues(schema, {
                deviceCode: record.deviceCode,
                userCode: record.userCode,
                clientId: record.clientId,
                scopes: record.scopes,
                status: record.status,
                userId: record.userId ?? null,
                createdAt: DateTime.toDateUtc(record.createdAt),
                expiresAt: DateTime.toDateUtc(record.expiresAt),
                lastPolledAt: DateTime.toDateUtc(record.lastPolledAt),
                interval: record.interval,
              }),
            )
            .execute(),
        ).pipe(Effect.as(record)),

      getByDeviceCode: (deviceCode) => readBy("getByDeviceCode", byDeviceCode(deviceCode)),

      getByUserCode: (userCode) => readBy("getByUserCode", byUserCode(userCode)),

      settle: (userCode, decision, now) =>
        Effect.gen(function* () {
          const found = yield* readBy("settle.read", byUserCode(userCode));
          if (Option.isNone(found)) return Option.none();
          const landed = yield* hit("settle", (db) =>
            db
              .update(table)
              .set(writeValues(schema, { status: decision.status, userId: decision.userId }))
              .where(
                and(
                  byUserCode(userCode),
                  eq(column.status, "pending"),
                  gte(column.expiresAt, DateTime.toDateUtc(now)),
                ),
              )
              .execute(),
          );

          return landed ? Option.some({ ...found.value, ...decision }) : Option.none();
        }),

      touch: (deviceCode, touch) =>
        Effect.gen(function* () {
          const values =
            "lastPolledAt" in touch
              ? writeValues(schema, { lastPolledAt: DateTime.toDateUtc(touch.lastPolledAt) })
              : writeValues(schema, { interval: touch.interval });
          yield* query("deviceAuthorization.touch", (db) =>
            db.update(table).set(values).where(byDeviceCode(deviceCode)).execute(),
          );
          return yield* readBy("touch.read", byDeviceCode(deviceCode));
        }),

      delete: (deviceCode) =>
        query("deviceAuthorization.delete", (db) =>
          db.delete(table).where(byDeviceCode(deviceCode)).execute(),
        ).pipe(Effect.asVoid),

      deleteByUserId: (userId) =>
        query("deviceAuthorization.deleteByUserId", (db) =>
          db.delete(table).where(eq(column.userId, userId)).execute(),
        ).pipe(Effect.asVoid),

      claimApproval: (deviceCode) =>
        Effect.gen(function* () {
          const found = Option.filter(
            yield* readBy("claimApproval.read", byDeviceCode(deviceCode)),
            (record) => record.status === "approved",
          );
          if (Option.isNone(found)) return Option.none();
          const claimed = yield* hit("claimApproval", (db) =>
            db
              .delete(table)
              .where(and(byDeviceCode(deviceCode), eq(column.status, "approved")))
              .execute(),
          );

          return claimed ? found : Option.none();
        }),
    };
  });

/** `DeviceAuthorizationStore` backed by drizzle, on top of {@link DrizzleDatabase}. */
export const layer = (
  tables: DeviceAuthorizationTableInput = defaultTables,
): Layer.Layer<Auth.DeviceAuthorization.DeviceAuthorizationStore, never, DrizzleDatabase> =>
  Layer.effect(Auth.DeviceAuthorization.DeviceAuthorizationStore, make(tables));
