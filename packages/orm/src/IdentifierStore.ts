/**
 * `IdentifierStore` over effect-orm: one row per identifier, unique by type and
 * value.
 */

import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as HashMap from "effect/HashMap";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Request from "effect/Request";
import * as RequestResolver from "effect/RequestResolver";
import * as Auth from "@thomasfosterau/effect-auth";
import { and, asc, eq, inArray, or } from "@thomasfosterau/effect-orm";
import {
  type IdentifierSchema,
  resolveIdentifiers,
  type SchemaInput,
  writeValues,
} from "./Columns.ts";
import { type OrmHandle, OrmDatabase } from "./Database.ts";
import {
  landed,
  presentKeys,
  queryRunner,
  type Query,
  routed,
  rowsAs,
  writeOptional,
} from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";

interface IdentifierRow {
  readonly id: string;
  readonly userId: string;
  readonly type: Auth.Identifier.IdentifierType;
  readonly value: string;
  readonly verified: boolean;
  readonly verifiedAt: DateTime.Utc | Option.Option<DateTime.Utc>;
  readonly createdAt: DateTime.Utc;
}

const asRows = rowsAs<IdentifierRow>();

const toIdentifier = (row: IdentifierRow): Auth.Identifier.Identifier => ({
  id: row.id,
  userId: row.userId,
  type: row.type,
  value: row.value,
  verified: row.verified,
  ...presentKeys({ verifiedAt: row.verifiedAt }),
  createdAt: row.createdAt,
});

/** `IdentifierStore` over the identifiers table of `schema`. */
export const make = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<typeof Auth.Identifier.IdentifierStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const handle = yield* OrmDatabase;
    const query = queryRunner(handle);
    const read = routed(handle);
    const identifiers = resolveIdentifiers(schema);
    const column = identifiers.columns;
    const table = identifiers.table;

    const insert = (identifier: Auth.Identifier.Identifier, label: string) =>
      query(label, (db) =>
        db.insert(table).values(
          writeValues(identifiers, {
            id: identifier.id,
            userId: identifier.userId,
            type: identifier.type,
            value: identifier.value,
            verified: identifier.verified,
            verifiedAt: writeOptional(identifier.verifiedAt),
            createdAt: identifier.createdAt,
          }),
        ),
      ).pipe(Effect.as(identifier));

    return {
      getByValue: (type, value) =>
        query("identifier.getByValue", (db) =>
          read(
            db
              .select(column)
              .from(table)
              .where(and(eq(column.type, type), eq(column.value, value)))
              .limit(1),
          ).asEffect(),
        ).pipe(Effect.map((rows) => Option.map(Array.head(asRows(rows)), toIdentifier))),

      listByUser: (userId) =>
        query("identifier.listByUser", (db) =>
          read(
            db
              .select(column)
              .from(table)
              .where(eq(column.userId, userId))
              .orderBy(asc(column.createdAt)),
          ).asEffect(),
        ).pipe(Effect.map((rows) => asRows(rows).map(toIdentifier))),

      create: (identifier) => insert(identifier, "identifier.create"),

      // Claim the new value first, so a taken one fails before the old one is
      // released; then release the old one, and give the new one back if
      // another writer released it first.
      replace: (from, to) => {
        const invalid = Auth.Identifier.replaceInputError(from, to);
        if (Option.isSome(invalid)) return Effect.fail(invalid.value);
        const matchesFrom = and(
          eq(column.id, from.id),
          eq(column.userId, from.userId),
          eq(column.type, from.type),
          eq(column.value, from.value),
        );
        return Effect.gen(function* () {
          const held = yield* query("identifier.replace.read", (db) =>
            db
              .select({ id: column.id })
              .from(table)
              .where(matchesFrom)
              .limit(1)
              .primary()
              .asEffect(),
          );
          if (Array.isReadonlyArrayEmpty(held)) return Option.none();
          yield* insert(to, "identifier.replace");
          const released = yield* query("identifier.replace.release", (db) =>
            db.deleteFrom(table).where(matchesFrom).returning({ id: column.id }),
          );
          if (landed(released)) return Option.some(to);
          yield* query("identifier.replace.unclaim", (db) =>
            db.deleteFrom(table).where(eq(column.id, to.id)),
          );

          return Option.none();
        });
      },

      setVerified: (id, verifiedAt) =>
        query("identifier.setVerified", (db) =>
          db
            .update(table)
            .set(writeValues(identifiers, { verified: true, verifiedAt }))
            .where(eq(column.id, id))
            .returning(column),
        ).pipe(Effect.map((rows) => Option.map(Array.head(asRows(rows)), toIdentifier))),

      delete: (id) =>
        query("identifier.delete", (db) => db.deleteFrom(table).where(eq(column.id, id))).pipe(
          Effect.asVoid,
        ),

      deleteByUser: (userId) =>
        query("identifier.deleteByUser", (db) =>
          db.deleteFrom(table).where(eq(column.userId, userId)),
        ).pipe(Effect.asVoid),
    } satisfies typeof Auth.Identifier.IdentifierStore.Service;
  });

/** `IdentifierStore` as a layer. */
export const layer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<Auth.Identifier.IdentifierStore, never, OrmDatabase> =>
  Layer.effect(Auth.Identifier.IdentifierStore, make(schema));

/** One identifier by type and value, for the batched resolver. */
export class GetIdentifierByValue extends Request.TaggedClass("GetIdentifierByValue")<
  { readonly type: Auth.Identifier.IdentifierType; readonly value: string },
  Option.Option<Auth.Identifier.Identifier>,
  Auth.Errors.AuthError
> {}

/** A user's identifiers, for the batched resolver. */
export class ListIdentifiersByUser extends Request.TaggedClass("ListIdentifiersByUser")<
  { readonly userId: string },
  ReadonlyArray<Auth.Identifier.Identifier>,
  Auth.Errors.AuthError
> {}

const withIdentifiers = <A>(
  schema: SchemaInput,
  build: (query: Query, read: ReturnType<typeof routed>, identifiers: IdentifierSchema) => A,
): Effect.Effect<A, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle: OrmHandle) =>
    build(queryRunner(handle), routed(handle), resolveIdentifiers(schema)),
  );

const pairKey = (type: string, value: string): string => `${type} ${value}`;

/** Resolve a batch of `GetIdentifierByValue`s with one query. */
export const makeByValueResolver = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<RequestResolver.RequestResolver<GetIdentifierByValue>, never, OrmDatabase> =>
  withIdentifiers(schema, (query, read, { columns: column, table }) =>
    RequestResolver.make<GetIdentifierByValue>((entries) =>
      Effect.gen(function* () {
        const clauses = Record.collect(
          Array.groupBy(entries, (entry): string => entry.request.type),
          (type, group) =>
            and(
              eq(column.type, type),
              inArray(column.value, Array.dedupe(group.map((entry) => entry.request.value))),
            ),
        );
        const rows = yield* query("identifier.getByValueMany", (db) =>
          read(
            db
              .select(column)
              .from(table)
              .where(or(...clauses)),
          ).asEffect(),
        );
        const byPair = HashMap.fromIterable(
          asRows(rows).map((row) => [pairKey(row.type, row.value), toIdentifier(row)] as const),
        );
        Array.forEach(entries, (entry) =>
          entry.completeUnsafe(
            Exit.succeed(HashMap.get(byPair, pairKey(entry.request.type, entry.request.value))),
          ),
        );
      }),
    ),
  );

/** Resolve a batch of `ListIdentifiersByUser`s with one query. */
export const makeByUserResolver = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<RequestResolver.RequestResolver<ListIdentifiersByUser>, never, OrmDatabase> =>
  withIdentifiers(schema, (query, read, { columns: column, table }) =>
    RequestResolver.make<ListIdentifiersByUser>((entries) =>
      Effect.gen(function* () {
        const userIds = Array.dedupe(entries.map((entry) => entry.request.userId));
        const rows = yield* query("identifier.listByUserMany", (db) =>
          read(
            db
              .select(column)
              .from(table)
              .where(inArray(column.userId, userIds))
              .orderBy(asc(column.createdAt)),
          ).asEffect(),
        );
        const byUser = Record.map(
          Array.groupBy(asRows(rows), (row) => row.userId),
          (userRows) => userRows.map(toIdentifier),
        );
        Array.forEach(entries, (entry) =>
          entry.completeUnsafe(
            Exit.succeed(Option.getOrElse(Record.get(byUser, entry.request.userId), () => [])),
          ),
        );
      }),
    ),
  );
