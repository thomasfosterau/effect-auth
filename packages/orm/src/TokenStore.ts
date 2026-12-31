/**
 * The email-verification and password-reset token stores over effect-orm: one
 * table, its rows told apart by purpose.
 */

import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, desc, eq } from "@thomasfosterau/effect-orm";
import {
  resolveTokenTable,
  type TokenPurpose,
  type TokenTableInput,
  writeValues,
} from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import { queryRunner, routed, rowsAs } from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";

interface TokenRecord {
  readonly token: string;
  readonly userId: string;
  readonly email: string;
  readonly createdAt: DateTime.Utc;
  readonly expiresAt: DateTime.Utc;
}

interface TokenStoreMethods {
  readonly create: (record: TokenRecord) => Effect.Effect<TokenRecord, Auth.Errors.AuthError>;
  readonly get: (token: string) => Effect.Effect<Option.Option<TokenRecord>, Auth.Errors.AuthError>;
  readonly consume: (
    token: string,
  ) => Effect.Effect<Option.Option<TokenRecord>, Auth.Errors.AuthError>;
  readonly delete: (token: string) => Effect.Effect<void, Auth.Errors.AuthError>;
  readonly deleteByUserId: (userId: string) => Effect.Effect<void, Auth.Errors.AuthError>;
  readonly getLatestByUserId: (
    userId: string,
  ) => Effect.Effect<Option.Option<TokenRecord>, Auth.Errors.AuthError>;
}

const asRows = rowsAs<TokenRecord>();
const first = (rows: ReadonlyArray<unknown>) => Array.head(asRows(rows));

const makeFor = (
  purpose: TokenPurpose,
  tables: TokenTableInput,
): Effect.Effect<TokenStoreMethods, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const schema = resolveTokenTable(tables);
    const table = schema.table;
    const { purpose: _purpose, ...column } = schema.columns;
    const byToken = (token: string) =>
      and(eq(schema.columns.token, token), eq(schema.columns.purpose, purpose));
    const byUser = (userId: string) =>
      and(eq(schema.columns.userId, userId), eq(schema.columns.purpose, purpose));

    return {
      create: (record) =>
        query(`${purpose}.create`, (db) =>
          db.insert(table).values(writeValues(schema, { ...record, purpose })),
        ).pipe(Effect.as(record)),

      get: (token) =>
        query(`${purpose}.get`, (db) =>
          read(db.select(column).from(table).where(byToken(token)).limit(1)).asEffect(),
        ).pipe(Effect.map(first)),

      // The delete's `RETURNING` decides the race: of two consumers, only the
      // one whose delete removed the row gets it.
      consume: (token) =>
        query(`${purpose}.consume`, (db) =>
          db.deleteFrom(table).where(byToken(token)).returning(column),
        ).pipe(Effect.map(first)),

      delete: (token) =>
        query(`${purpose}.delete`, (db) => db.deleteFrom(table).where(byToken(token))).pipe(
          Effect.asVoid,
        ),

      deleteByUserId: (userId) =>
        query(`${purpose}.deleteByUserId`, (db) => db.deleteFrom(table).where(byUser(userId))).pipe(
          Effect.asVoid,
        ),

      getLatestByUserId: (userId) =>
        query(`${purpose}.getLatestByUserId`, (db) =>
          read(
            db
              .select(column)
              .from(table)
              .where(byUser(userId))
              .orderBy(desc(column.createdAt))
              .limit(1),
          ).asEffect(),
        ).pipe(Effect.map(first)),
    };
  });

/** `EmailVerificationStore` over the tokens table of `tables`. */
export const makeEmailVerificationStore = (
  tables: TokenTableInput = defaultTables,
): Effect.Effect<typeof Auth.Email.EmailVerificationStore.Service, never, OrmDatabase> =>
  makeFor("email-verification", tables);

/** `PasswordResetStore` over the tokens table of `tables`. */
export const makePasswordResetStore = (
  tables: TokenTableInput = defaultTables,
): Effect.Effect<typeof Auth.Password.PasswordResetStore.Service, never, OrmDatabase> =>
  makeFor("password-reset", tables);

/** `EmailVerificationStore` as a layer. */
export const emailVerificationLayer = (
  tables: TokenTableInput = defaultTables,
): Layer.Layer<Auth.Email.EmailVerificationStore, never, OrmDatabase> =>
  Layer.effect(Auth.Email.EmailVerificationStore, makeEmailVerificationStore(tables));

/** `PasswordResetStore` as a layer. */
export const passwordResetLayer = (
  tables: TokenTableInput = defaultTables,
): Layer.Layer<Auth.Password.PasswordResetStore, never, OrmDatabase> =>
  Layer.effect(Auth.Password.PasswordResetStore, makePasswordResetStore(tables));

/** Both token stores. */
export const layer = (
  tables: TokenTableInput = defaultTables,
): Layer.Layer<
  Auth.Email.EmailVerificationStore | Auth.Password.PasswordResetStore,
  never,
  OrmDatabase
> => Layer.merge(emailVerificationLayer(tables), passwordResetLayer(tables));
