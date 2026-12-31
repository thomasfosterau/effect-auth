/**
 * `UserStore` over effect-orm, reading promoted attributes from their own
 * columns and the rest from the attribute bag.
 */

import * as Array from "effect/Array";
import type * as DateTime from "effect/DateTime";
import * as Effect from "effect/Effect";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Request from "effect/Request";
import * as RequestResolver from "effect/RequestResolver";
import * as Auth from "@thomasfosterau/effect-auth";
import { eq, inArray } from "@thomasfosterau/effect-orm";
import {
  type PromotedColumnValue,
  resolveSchema,
  type SchemaInput,
  type UserSchema,
} from "./Columns.ts";
import { OrmDatabase } from "./Database.ts";
import {
  type ColumnSelection,
  completeById,
  presentKeys,
  queryRunner,
  routed,
  rowsAs,
  valueOrElse,
} from "./internal.ts";
import { tables as defaultTables } from "./Pg.ts";

type PromotedKey = `promoted:${string}`;

const promotedKey = (attribute: string): PromotedKey => `promoted:${attribute}`;

/** A users row as the stores select it. */
export interface UserRow {
  readonly id: string;
  readonly name: string | Option.Option<string>;
  readonly image: string | Option.Option<string>;
  readonly attributes?: Auth.Types.JsonObject | Option.Option<Auth.Types.JsonObject>;
  readonly createdAt: DateTime.Utc;
  readonly updatedAt: DateTime.Utc;
  readonly [promoted: PromotedKey]: PromotedColumnValue | undefined;
}

/**
 * The columns the user stores select: every mapped column but the password
 * hash, with each promoted attribute's column under `promoted:<attribute>`.
 */
export const selection = (users: UserSchema): ColumnSelection => {
  const { passwordHash: _passwordHash, ...columns } = users.columns;
  return {
    ...Record.filter(columns, (column) => column !== undefined),
    ...Record.mapKeys(users.promoted, promotedKey),
  };
};

/**
 * A row back to a user: the bag's attributes overlaid by the promoted ones. A
 * promoted attribute whose column is `NULL` is absent.
 */
export const userFromRow =
  (users: UserSchema) =>
  (row: UserRow): Auth.Types.User => {
    const stored = valueOrElse(row.attributes, () => ({}));
    const bag = Record.filter(
      stored,
      (_value, attribute) => !Record.has(users.promoted, attribute),
    );
    const promoted = presentKeys(
      Record.map(users.promoted, (_column, attribute) => row[promotedKey(attribute)]),
    );
    return {
      id: row.id,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt,
      attributes: { ...bag, ...promoted },
      ...presentKeys({ name: row.name, image: row.image }),
    };
  };

/** `UserStore` over the users table of `schema`. */
export const make = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<typeof Auth.UserStore.UserStore.Service, never, OrmDatabase> =>
  Effect.gen(function* () {
    const handle = yield* OrmDatabase;
    const query = queryRunner(handle);
    const read = routed(handle);
    const users = resolveSchema(schema).users;
    const projection = selection(users);
    const toUser = userFromRow(users);
    const asRows = rowsAs<UserRow>();

    return {
      get: (userId) =>
        query("user.get", (db) =>
          read(
            db.select(projection).from(users.table).where(eq(users.columns.id, userId)).limit(1),
          ).asEffect(),
        ).pipe(Effect.map((rows) => Option.map(Array.head(asRows(rows)), toUser))),
    } satisfies typeof Auth.UserStore.UserStore.Service;
  });

/** `UserStore` as a layer. */
export const layer = (
  schema: SchemaInput = defaultTables,
): Layer.Layer<Auth.UserStore.UserStore, never, OrmDatabase> =>
  Layer.effect(Auth.UserStore.UserStore, make(schema));

/** One user by id, for the batched resolver. */
export class GetUser extends Request.TaggedClass("GetUser")<
  { readonly id: string },
  Option.Option<Auth.Types.User>,
  Auth.Errors.AuthError
> {}

/** Resolve a batch of `GetUser`s with one query. */
export const makeResolver = (
  schema: SchemaInput = defaultTables,
): Effect.Effect<RequestResolver.RequestResolver<GetUser>, never, OrmDatabase> =>
  Effect.map(OrmDatabase, (handle) => {
    const query = queryRunner(handle);
    const read = routed(handle);
    const users = resolveSchema(schema).users;
    const projection = selection(users);
    const asRows = rowsAs<UserRow>();
    return RequestResolver.make<GetUser>((entries) =>
      completeById(
        entries,
        (ids) =>
          query("user.getMany", (db) =>
            read(
              db.select(projection).from(users.table).where(inArray(users.columns.id, ids)),
            ).asEffect(),
          ).pipe(Effect.map(asRows)),
        userFromRow(users),
      ),
    );
  });
