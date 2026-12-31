/**
 * `DeviceAuthorizationStore` over effect-orm: the device authorization grant's
 * pending requests, settled once and claimed once.
 */

import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, eq, gte } from "@thomasfosterau/effect-orm";
import {
  type DeviceAuthorizationTableInput,
  resolveDeviceAuthorizationTable,
  writeValues,
} from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import { presentKeys, queryRunner, routed, rowsAs, writeOptional } from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";

type DeviceRecord = Auth.DeviceAuthorization.DeviceAuthorizationRecord;

interface Row {
  readonly deviceCode: string;
  readonly userCode: string;
  readonly clientId: string;
  readonly scopes: ReadonlyArray<string>;
  readonly status: Auth.DeviceAuthorization.DeviceAuthorizationStatus;
  readonly userId: string | Option.Option<string>;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
  readonly lastPolledAt: DateTime.Utc;
  readonly interval: number;
}

const asRows = rowsAs<Row>();

const toRecord = ({ userId, ...row }: Row): DeviceRecord => ({
  ...row,
  ...presentKeys({ userId }),
});

const first = (rows: ReadonlyArray<unknown>) => Option.map(Array.head(asRows(rows)), toRecord);

/** `DeviceAuthorizationStore` over the device authorizations table of `tables`. */
export const make = (
  tables: DeviceAuthorizationTableInput = defaultTables,
): Effect.Effect<
  typeof Auth.DeviceAuthorization.DeviceAuthorizationStore.Service,
  never,
  OrmDatabase
> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const schema = resolveDeviceAuthorizationTable(tables);
    const table = schema.table;
    const column = schema.columns;
    const byDeviceCode = (deviceCode: string) => eq(column.deviceCode, deviceCode);
    const byUserCode = (userCode: string) => eq(column.userCode, userCode);

    return {
      create: (record) =>
        query("deviceAuthorization.create", (db) =>
          db.insert(table).values(
            writeValues(schema, {
              ...record,
              userId: writeOptional(record.userId),
            }),
          ),
        ).pipe(Effect.as(record)),

      getByDeviceCode: (deviceCode) =>
        query("deviceAuthorization.getByDeviceCode", (db) =>
          read(db.select(column).from(table).where(byDeviceCode(deviceCode)).limit(1)).asEffect(),
        ).pipe(Effect.map(first)),

      getByUserCode: (userCode) =>
        query("deviceAuthorization.getByUserCode", (db) =>
          read(db.select(column).from(table).where(byUserCode(userCode)).limit(1)).asEffect(),
        ).pipe(Effect.map(first)),

      settle: (userCode, decision, now) =>
        query("deviceAuthorization.settle", (db) =>
          db
            .update(table)
            .set(writeValues(schema, { status: decision.status, userId: decision.userId }))
            .where(
              and(byUserCode(userCode), eq(column.status, "pending"), gte(column.expiresAt, now)),
            )
            .returning(column),
        ).pipe(Effect.map(first)),

      touch: (deviceCode, touch) =>
        query("deviceAuthorization.touch", (db) =>
          db
            .update(table)
            .set(
              writeValues(
                schema,
                "lastPolledAt" in touch
                  ? { lastPolledAt: touch.lastPolledAt }
                  : { interval: touch.interval },
              ),
            )
            .where(byDeviceCode(deviceCode))
            .returning(column),
        ).pipe(Effect.map(first)),

      delete: (deviceCode) =>
        query("deviceAuthorization.delete", (db) =>
          db.deleteFrom(table).where(byDeviceCode(deviceCode)),
        ).pipe(Effect.asVoid),

      deleteByUserId: (userId) =>
        query("deviceAuthorization.deleteByUserId", (db) =>
          db.deleteFrom(table).where(eq(column.userId, userId)),
        ).pipe(Effect.asVoid),

      // The delete's `RETURNING` decides the race: only one poll claims an
      // approval.
      claimApproval: (deviceCode) =>
        query("deviceAuthorization.claimApproval", (db) =>
          db
            .deleteFrom(table)
            .where(and(byDeviceCode(deviceCode), eq(column.status, "approved")))
            .returning(column),
        ).pipe(Effect.map(first)),
    } satisfies typeof Auth.DeviceAuthorization.DeviceAuthorizationStore.Service;
  });

/** `DeviceAuthorizationStore` as a layer. */
export const layer = (
  tables: DeviceAuthorizationTableInput = defaultTables,
): Layer.Layer<Auth.DeviceAuthorization.DeviceAuthorizationStore, never, OrmDatabase> =>
  Layer.effect(Auth.DeviceAuthorization.DeviceAuthorizationStore, make(tables));
