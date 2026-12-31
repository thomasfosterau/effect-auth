/**
 * `IdentifierStore` for an application whose users row holds the email
 * address: one email identifier per user, its id the user's id.
 */

import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, eq, isNotNull, isNull } from "@thomasfosterau/effect-orm";
import type * as OrmTable from "@thomasfosterau/effect-orm/Table";
import {
  type ColumnKey,
  resolveTable,
  type TableSchema,
  type TableSpec,
  writeValues,
} from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import {
  type ColumnSelection,
  presentKeys,
  queryRunner,
  routed,
  rowsAs,
  valueOption,
  writeOptional,
} from "./internal.ts";

export interface SingleTableUserColumnNames<T extends OrmTable.AnyTable> {
  readonly id: ColumnKey<T, string>;
  readonly email: ColumnKey<T, string | Option.Option<string>>;
  readonly emailVerified: ColumnKey<T, boolean>;
  /** Leave out when the table keeps no verification time. */
  readonly emailVerifiedAt?: ColumnKey<T, DateTime.Utc | Option.Option<DateTime.Utc>>;
  readonly createdAt: ColumnKey<T, DateTime.Utc>;
}

type Field = keyof SingleTableUserColumnNames<OrmTable.AnyTable>;

/** The users mapping, and whether its email column takes `NULL`. */
export type SingleTableUsers = TableSchema<Exclude<Field, "emailVerifiedAt">> & {
  readonly columns: { readonly emailVerifiedAt?: OrmTable.AnyColumn };
  readonly emailNullable: boolean;
};

/** Map the store onto the application's users table. */
export const defineUsers = <T extends OrmTable.AnyTable>(
  spec: TableSpec<T, SingleTableUserColumnNames<T>>,
): SingleTableUsers => {
  const users = resolveTable<Field>(spec);
  return { ...users, emailNullable: !users.columns.email.config.notNull };
};

interface UserRow {
  readonly id: string;
  readonly email: string | Option.Option<string>;
  readonly emailVerified: boolean;
  readonly emailVerifiedAt?: DateTime.Utc | Option.Option<DateTime.Utc>;
  readonly createdAt: DateTime.Utc;
}

const asRows = rowsAs<UserRow>();

const emailOf = (row: UserRow): Option.Option<string> => valueOption(row.email);

const toIdentifier = (row: UserRow): Option.Option<Auth.Identifier.Identifier> =>
  Option.map(emailOf(row), (email) => ({
    id: row.id,
    userId: row.id,
    type: "email",
    value: email,
    verified: row.emailVerified,
    createdAt: row.createdAt,
    ...presentKeys({ verifiedAt: row.emailVerifiedAt }),
  }));

const firstIdentifier = (rows: ReadonlyArray<unknown>) =>
  Option.flatMap(Array.head(asRows(rows)), toIdentifier);

/** The single-table `IdentifierStore` over `users`. */
export const make = (
  users: SingleTableUsers,
): Effect.Effect<typeof Auth.Identifier.IdentifierStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const handle = yield* OrmDatabase;
    const query = queryRunner(handle);
    const read = routed(handle);
    const column = users.columns;
    const table = users.table;
    const verifiedAtColumn = column.emailVerifiedAt;
    const selection: ColumnSelection = {
      id: column.id,
      email: column.email,
      emailVerified: column.emailVerified,
      createdAt: column.createdAt,
      ...(verifiedAtColumn !== undefined && { emailVerifiedAt: verifiedAtColumn }),
    };

    const verifiedAtWrite = (value: DateTime.Utc | undefined) =>
      verifiedAtColumn === undefined ? {} : { [verifiedAtColumn.key]: writeOptional(value) };

    const readUser = (userId: string, label: string) =>
      query(label, (db) =>
        db.select(selection).from(table).where(eq(column.id, userId)).limit(1).primary().asEffect(),
      ).pipe(Effect.map((rows) => Array.head(asRows(rows))));

    const clearEmail = (userId: string, label: string) =>
      query(label, (db) =>
        db
          .update(table)
          .set({
            ...writeValues(users, { email: Option.none(), emailVerified: false }),
            ...verifiedAtWrite(undefined),
          })
          .where(eq(column.id, userId)),
      ).pipe(Effect.asVoid);

    const refuseClear = (userId: string) =>
      readUser(userId, "identifier.delete.read").pipe(
        Effect.flatMap((row) =>
          Option.isNone(row)
            ? Effect.void
            : Effect.fail(
                new Auth.Errors.AuthError({
                  message:
                    "the single-table IdentifierStore cannot remove the email of a user whose email column is NOT NULL: the address would be left NULL. Deleting the user row removes it.",
                }),
              ),
        ),
      );

    return {
      getByValue: (type, value) =>
        type !== "email"
          ? Effect.succeedNone
          : query("identifier.getByValue", (db) =>
              read(
                db.select(selection).from(table).where(eq(column.email, value)).limit(1),
              ).asEffect(),
            ).pipe(Effect.map(firstIdentifier)),

      listByUser: (userId) =>
        query("identifier.listByUser", (db) =>
          read(
            db
              .select(selection)
              .from(table)
              .where(and(eq(column.id, userId), isNotNull(column.email))),
          ).asEffect(),
        ).pipe(Effect.map((rows) => Array.getSomes(asRows(rows).map(toIdentifier)))),

      create: (identifier) => {
        if (identifier.type !== "email") {
          return Effect.fail(
            new Auth.Identifier.IdentifierRefusedError({
              message: `the single-table IdentifierStore holds email identifiers only; a ${identifier.type} identifier needs the multi-identifier store`,
              identifierType: identifier.type,
            }),
          );
        }
        return Effect.gen(function* () {
          const current = yield* readUser(identifier.userId, "identifier.create.read");
          if (Option.isNone(current)) {
            return yield* new Auth.Errors.AuthError({
              message: "the single-table IdentifierStore has no user row to hold the email",
            });
          }
          if (Option.isSome(emailOf(current.value))) {
            return yield* new Auth.Identifier.IdentifierRefusedError({
              message:
                "the single-table IdentifierStore allows one email identifier per user, and this user already has one",
              identifierType: "email",
            });
          }
          const rows = yield* query("identifier.create", (db) =>
            db
              .update(table)
              .set({
                ...writeValues(users, {
                  email: identifier.value,
                  emailVerified: identifier.verified,
                }),
                ...verifiedAtWrite(identifier.verifiedAt),
              })
              .where(and(eq(column.id, identifier.userId), isNull(column.email)))
              .returning(selection),
          );
          const claimed = firstIdentifier(rows);
          if (Option.isNone(claimed)) {
            return yield* new Auth.Errors.AuthError({
              message: "the user's email changed while it was being claimed",
            });
          }

          return claimed.value;
        });
      },

      replace: (from, to) => {
        const invalid = Auth.Identifier.replaceInputError(from, to);
        if (Option.isSome(invalid)) return Effect.fail(invalid.value);
        if (from.type !== "email") {
          return Effect.fail(
            new Auth.Errors.AuthError({
              message: `the single-table IdentifierStore holds email identifiers only; a ${from.type} identifier needs the multi-identifier store`,
            }),
          );
        }
        if (from.id !== from.userId) return Effect.succeedNone;
        return query("identifier.replace", (db) =>
          db
            .update(table)
            .set({
              ...writeValues(users, { email: to.value, emailVerified: to.verified }),
              ...verifiedAtWrite(to.verifiedAt),
            })
            .where(and(eq(column.id, from.userId), eq(column.email, from.value)))
            .returning(selection),
        ).pipe(Effect.map(firstIdentifier));
      },

      setVerified: (id, verifiedAt) =>
        query("identifier.setVerified", (db) =>
          db
            .update(table)
            .set({ ...writeValues(users, { emailVerified: true }), ...verifiedAtWrite(verifiedAt) })
            .where(and(eq(column.id, id), isNotNull(column.email)))
            .returning(selection),
        ).pipe(Effect.map(firstIdentifier)),

      delete: (id) => (users.emailNullable ? clearEmail(id, "identifier.delete") : refuseClear(id)),

      deleteByUser: (userId) =>
        users.emailNullable ? clearEmail(userId, "identifier.deleteByUser") : Effect.void,
    } satisfies typeof Auth.Identifier.IdentifierStore.Service;
  });

/** The single-table `IdentifierStore` as a layer. */
export const layer = (
  users: SingleTableUsers,
): Layer.Layer<Auth.Identifier.IdentifierStore, never, OrmDatabase> =>
  Layer.effect(Auth.Identifier.IdentifierStore, make(users));
